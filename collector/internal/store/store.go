// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

// Package store persists enrolled devices and the visit events they
// report, in a single SQLite file.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS devices (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	token_hash BLOB NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS visit_events (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id   TEXT NOT NULL REFERENCES devices(id),
	ts          INTEGER NOT NULL,
	domain      TEXT,
	remote_ip   TEXT NOT NULL,
	port        INTEGER NOT NULL,
	proto       TEXT NOT NULL,
	client_app  TEXT,
	bytes_in    INTEGER NOT NULL,
	bytes_out   INTEGER NOT NULL,
	duration_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS visit_events_device_ts ON visit_events(device_id, ts);
`

// migrations runs against a database that may already have the
// visit_events table from before client_app existed -- CREATE TABLE IF
// NOT EXISTS above never alters an existing table, so a column added
// after the fact needs its own ALTER TABLE here. Run after schema, and
// tolerant of already having been applied (sqlite's own wording for
// that, checked by substring since the driver doesn't expose a typed
// error for it), so this stays a no-op on every later startup.
func migrations(db *sql.DB) error {
	if _, err := db.Exec(`ALTER TABLE visit_events ADD COLUMN client_app TEXT`); err != nil {
		if strings.Contains(err.Error(), "duplicate column name") {
			return nil
		}
		return fmt.Errorf("add client_app column: %w", err)
	}
	return nil
}

// Store is a handle on the collector's SQLite database.
type Store struct {
	db *sql.DB
}

// Open creates or opens the SQLite database at path and ensures the
// schema exists.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite only tolerates one writer at a time; the collector's write
	// volume is personal-scale, so serializing through one connection is
	// simpler than WAL tuning.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := migrations(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply migrations: %w", err)
	}
	return &Store{db: db}, nil
}

// Close releases the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// Device is one enrolled, reporting endpoint.
type Device struct {
	ID        string
	Name      string
	CreatedAt time.Time
}

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// CreateDevice registers a new device and returns its id and a bearer
// token. The token is returned only here; only its hash is stored.
func (s *Store) CreateDevice(name string) (id string, token string, err error) {
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return "", "", fmt.Errorf("generate device id: %w", err)
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", "", fmt.Errorf("generate token: %w", err)
	}
	id = hex.EncodeToString(idBytes)
	token = hex.EncodeToString(tokenBytes)

	_, err = s.db.Exec(
		`INSERT INTO devices (id, name, token_hash, created_at) VALUES (?, ?, ?, ?)`,
		id, name, hashToken(token), time.Now().Unix(),
	)
	if err != nil {
		return "", "", fmt.Errorf("insert device: %w", err)
	}
	return id, token, nil
}

// Authenticate reports whether token is the current bearer token for
// device id. It returns (false, nil) for an unknown device or a wrong
// token, and a non-nil error only on a genuine query failure.
func (s *Store) Authenticate(deviceID, token string) (bool, error) {
	var stored []byte
	err := s.db.QueryRow(`SELECT token_hash FROM devices WHERE id = ?`, deviceID).Scan(&stored)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("query device: %w", err)
	}
	given := hashToken(token)
	return subtle.ConstantTimeCompare(stored, given) == 1, nil
}

// ListDevices returns every enrolled device, most recently created first.
func (s *Store) ListDevices() ([]Device, error) {
	rows, err := s.db.Query(`SELECT id, name, created_at FROM devices ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("query devices: %w", err)
	}
	defer rows.Close()

	var devices []Device
	for rows.Next() {
		var d Device
		var createdAt int64
		if err := rows.Scan(&d.ID, &d.Name, &createdAt); err != nil {
			return nil, fmt.Errorf("scan device: %w", err)
		}
		d.CreatedAt = time.Unix(createdAt, 0).UTC()
		devices = append(devices, d)
	}
	return devices, rows.Err()
}

// GetDevice returns the device with the given id, or (Device{}, false, nil)
// if none exists.
func (s *Store) GetDevice(id string) (Device, bool, error) {
	var d Device
	var createdAt int64
	err := s.db.QueryRow(`SELECT id, name, created_at FROM devices WHERE id = ?`, id).
		Scan(&d.ID, &d.Name, &createdAt)
	if err == sql.ErrNoRows {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, fmt.Errorf("query device: %w", err)
	}
	d.CreatedAt = time.Unix(createdAt, 0).UTC()
	return d, true, nil
}

// VisitEvent is one correlated, on-device-joined network visit, as
// reported by an agent.
type VisitEvent struct {
	DeviceID   string
	TS         time.Time
	Domain     *string // nil when no DNS answer correlated to this flow
	RemoteIP   string
	Port       int
	Proto      string
	ClientApp  *string // nil when the agent couldn't resolve an originating app
	BytesIn    int64
	BytesOut   int64
	DurationMS int64
}

// InsertEvents appends events to the store. Empty input is a no-op.
func (s *Store) InsertEvents(events []VisitEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`
		INSERT INTO visit_events
			(device_id, ts, domain, remote_ip, port, proto, client_app, bytes_in, bytes_out, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert: %w", err)
	}
	defer stmt.Close()

	for _, e := range events {
		if _, err := stmt.Exec(
			e.DeviceID, e.TS.Unix(), e.Domain, e.RemoteIP, e.Port, e.Proto, e.ClientApp,
			e.BytesIn, e.BytesOut, e.DurationMS,
		); err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
	}
	return tx.Commit()
}

// QueryEvents returns events for a device within [since, until), newest
// first.
func (s *Store) QueryEvents(deviceID string, since, until time.Time) ([]VisitEvent, error) {
	rows, err := s.db.Query(`
		SELECT device_id, ts, domain, remote_ip, port, proto, client_app, bytes_in, bytes_out, duration_ms
		FROM visit_events
		WHERE device_id = ? AND ts >= ? AND ts < ?
		ORDER BY ts DESC
	`, deviceID, since.Unix(), until.Unix())
	if err != nil {
		return nil, fmt.Errorf("query events: %w", err)
	}
	defer rows.Close()

	var events []VisitEvent
	for rows.Next() {
		var e VisitEvent
		var ts int64
		if err := rows.Scan(
			&e.DeviceID, &ts, &e.Domain, &e.RemoteIP, &e.Port, &e.Proto, &e.ClientApp,
			&e.BytesIn, &e.BytesOut, &e.DurationMS,
		); err != nil {
			return nil, fmt.Errorf("scan event: %w", err)
		}
		e.TS = time.Unix(ts, 0).UTC()
		events = append(events, e)
	}
	return events, rows.Err()
}

// DeleteEvents removes every visit event recorded for a device,
// irreversibly. Used to clear accumulated noise (e.g. from before a
// correlation bug fix) without deleting the device enrollment itself.
func (s *Store) DeleteEvents(deviceID string) error {
	_, err := s.db.Exec(`DELETE FROM visit_events WHERE device_id = ?`, deviceID)
	if err != nil {
		return fmt.Errorf("delete events: %w", err)
	}
	return nil
}
