// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

// Package dashboard serves the administrator-only views: a per-device
// activity report, and device enrollment.
package dashboard

import (
	"crypto/subtle"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

// Handler serves the admin dashboard, gated by HTTP basic auth against a
// single configured admin credential.
func Handler(s *store.Store, adminUser, adminPass string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		devices, err := s.ListDevices()
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if err := indexTemplate.Execute(w, devices); err != nil {
			http.Error(w, "render error", http.StatusInternalServerError)
		}
	})

	mux.HandleFunc("POST /devices", func(w http.ResponseWriter, r *http.Request) {
		name := r.FormValue("name")
		if name == "" {
			http.Error(w, "name is required", http.StatusBadRequest)
			return
		}
		id, token, err := s.CreateDevice(name)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if err := createdTemplate.Execute(w, struct{ ID, Name, Token string }{id, name, token}); err != nil {
			http.Error(w, "render error", http.StatusInternalServerError)
		}
	})

	mux.HandleFunc("GET /devices/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		device, found, err := s.GetDevice(id)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if !found {
			http.NotFound(w, r)
			return
		}

		days := 7
		// QueryEvents' upper bound is exclusive at one-second resolution;
		// pad it forward so an event timestamped in the same second as
		// this request still shows up instead of racing the boundary.
		until := time.Now().UTC().Add(time.Minute)
		since := until.AddDate(0, 0, -days)
		events, err := s.QueryEvents(id, since, until)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		report := buildReport(device, events, days)
		if err := deviceTemplate.Execute(w, report); err != nil {
			http.Error(w, "render error", http.StatusInternalServerError)
		}
	})

	return basicAuth(adminUser, adminPass, mux)
}

func basicAuth(user, pass string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, ok := r.BasicAuth()
		userMatch := subtle.ConstantTimeCompare([]byte(gotUser), []byte(user)) == 1
		passMatch := subtle.ConstantTimeCompare([]byte(gotPass), []byte(pass)) == 1
		if !ok || !userMatch || !passMatch {
			w.Header().Set("WWW-Authenticate", `Basic realm="karst-sentry"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// domainSummary is one row of a device's top-domains table. `Domain` is
// the remote IP address itself when no DNS answer correlated to any of
// this row's flows -- never the literal placeholder "(unresolved)" a
// reader can't act on, since the IP is exactly what a parent would need
// to look up what the unresolved destination actually was.
type domainSummary struct {
	Domain    string
	Visits    int
	BytesIn   int64
	BytesOut  int64
	FirstSeen time.Time
	LastSeen  time.Time
}

// daySummary is one row of a device's day-by-day timeline.
type daySummary struct {
	Day       string
	Visits    int
	BytesIn   int64
	BytesOut  int64
	FirstSeen time.Time
	LastSeen  time.Time
}

type deviceReport struct {
	Device      store.Device
	Days        int
	TotalVisits int
	TopDomains  []domainSummary
	Timeline    []daySummary
}

func buildReport(device store.Device, events []store.VisitEvent, days int) deviceReport {
	byDomain := map[string]*domainSummary{}
	byDay := map[string]*daySummary{}

	for _, e := range events {
		domain := e.RemoteIP
		if e.Domain != nil && *e.Domain != "" {
			domain = *e.Domain
		}

		d := byDomain[domain]
		if d == nil {
			d = &domainSummary{Domain: domain, FirstSeen: e.TS, LastSeen: e.TS}
			byDomain[domain] = d
		}
		d.Visits++
		d.BytesIn += e.BytesIn
		d.BytesOut += e.BytesOut
		if e.TS.Before(d.FirstSeen) {
			d.FirstSeen = e.TS
		}
		if e.TS.After(d.LastSeen) {
			d.LastSeen = e.TS
		}

		day := e.TS.Format("2006-01-02")
		dy := byDay[day]
		if dy == nil {
			dy = &daySummary{Day: day, FirstSeen: e.TS, LastSeen: e.TS}
			byDay[day] = dy
		}
		dy.Visits++
		dy.BytesIn += e.BytesIn
		dy.BytesOut += e.BytesOut
		if e.TS.Before(dy.FirstSeen) {
			dy.FirstSeen = e.TS
		}
		if e.TS.After(dy.LastSeen) {
			dy.LastSeen = e.TS
		}
	}

	var topDomains []domainSummary
	for _, d := range byDomain {
		topDomains = append(topDomains, *d)
	}
	sort.Slice(topDomains, func(i, j int) bool {
		return topDomains[i].BytesIn+topDomains[i].BytesOut > topDomains[j].BytesIn+topDomains[j].BytesOut
	})

	var timeline []daySummary
	for _, dy := range byDay {
		timeline = append(timeline, *dy)
	}
	sort.Slice(timeline, func(i, j int) bool { return timeline[i].Day > timeline[j].Day })

	return deviceReport{
		Device:      device,
		Days:        days,
		TotalVisits: len(events),
		TopDomains:  topDomains,
		Timeline:    timeline,
	}
}

var funcs = template.FuncMap{
	"bytes": formatBytes,
	"span":  formatSpan,
}

// formatSpan renders when a row's requests actually occurred, not just
// how many -- a single timestamp if every request landed in the same
// minute, otherwise a "first - last" range in layout.
func formatSpan(first, last time.Time, layout string) string {
	if first.Format(layout) == last.Format(layout) {
		return first.Format(layout)
	}
	return fmt.Sprintf("%s - %s", first.Format(layout), last.Format(layout))
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

var indexTemplate = template.Must(template.New("index").Funcs(funcs).Parse(`
<!DOCTYPE html>
<html><head><title>karst-sentry</title></head>
<body>
<h1>karst-sentry</h1>
<h2>Devices</h2>
<ul>
{{range .}}
  <li><a href="/devices/{{.ID}}">{{.Name}}</a> (enrolled {{.CreatedAt.Format "2006-01-02"}})</li>
{{else}}
  <li>No devices enrolled yet.</li>
{{end}}
</ul>
<h2>Enroll a new device</h2>
<form method="POST" action="/devices">
  <input type="text" name="name" placeholder="device name" required>
  <button type="submit">Enroll</button>
</form>
</body></html>
`))

var createdTemplate = template.Must(template.New("created").Parse(`
<!DOCTYPE html>
<html><head><title>Device enrolled</title></head>
<body>
<h1>Device enrolled</h1>
<p>Name: {{.Name}}</p>
<p>ID: <code>{{.ID}}</code></p>
<p><strong>Token (shown once, not recoverable): <code>{{.Token}}</code></strong></p>
<p>Configure the agent with this ID and token. <a href="/">Back</a></p>
</body></html>
`))

var deviceTemplate = template.Must(template.New("device").Funcs(funcs).Parse(`
<!DOCTYPE html>
<html><head><title>{{.Device.Name}} - karst-sentry</title></head>
<body>
<h1>{{.Device.Name}}</h1>
<p>Last {{.Days}} days: {{.TotalVisits}} visits.</p>

<h2>Top domains by data transferred</h2>
<table border="1" cellpadding="4">
<tr><th>Domain</th><th>Visits</th><th>When</th><th>Downloaded</th><th>Uploaded</th></tr>
{{range .TopDomains}}
<tr><td>{{.Domain}}</td><td>{{.Visits}}</td><td>{{span .FirstSeen .LastSeen "2006-01-02 15:04"}}</td><td>{{bytes .BytesIn}}</td><td>{{bytes .BytesOut}}</td></tr>
{{else}}
<tr><td colspan="5">No activity in this window.</td></tr>
{{end}}
</table>

<h2>Timeline</h2>
<table border="1" cellpadding="4">
<tr><th>Day</th><th>Visits</th><th>When</th><th>Downloaded</th><th>Uploaded</th></tr>
{{range .Timeline}}
<tr><td>{{.Day}}</td><td>{{.Visits}}</td><td>{{span .FirstSeen .LastSeen "15:04"}}</td><td>{{bytes .BytesIn}}</td><td>{{bytes .BytesOut}}</td></tr>
{{end}}
</table>

<p><a href="/">Back</a></p>
</body></html>
`))
