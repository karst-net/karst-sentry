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
	"net/url"
	"sort"
	"strings"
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

		since, until, rangeKey := resolveTimeRange(r.URL.Query())
		events, err := s.QueryEvents(id, since, until)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		days := int(until.Sub(since).Hours()/24) + 1
		report := buildReport(device, events, days)
		report.RangeLabel = rangeLabel(rangeKey)
		report.Ranges = buildRanges(r.URL.Query(), rangeKey)
		applySort(r.URL.Query(), &report)
		if err := deviceTemplate.Execute(w, report); err != nil {
			http.Error(w, "render error", http.StatusInternalServerError)
		}
	})

	mux.HandleFunc("POST /devices/{id}/clear", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteEvents(id); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/devices/"+id, http.StatusSeeOther)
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
	Protocols string
	BytesIn   int64
	BytesOut  int64
	FirstSeen time.Time
	LastSeen  time.Time
	protoSet  map[string]bool
}

// daySummary is one row of a device's day-by-day timeline.
type daySummary struct {
	Day       string
	Visits    int
	Protocols string
	BytesIn   int64
	BytesOut  int64
	FirstSeen time.Time
	LastSeen  time.Time
	protoSet  map[string]bool
}

type deviceReport struct {
	Device      store.Device
	Days        int
	RangeLabel  string
	TotalVisits int
	TopDomains  []domainSummary
	Timeline    []daySummary
	// Rendered, ready-to-link column headers for each table -- built by
	// applySort, not buildReport, since they depend on the request's
	// current sort query params, not just the events.
	DomainHeaders []sortHeader
	DayHeaders    []sortHeader
	// The row of time-range links (Today/Yesterday/7d/30d/All) above
	// the tables -- also built outside buildReport, same reason.
	Ranges []rangeLink
}

type rangeLink struct {
	Label  string
	Href   string
	Active bool
}

// sortHeader is one clickable column header: its label, the link that
// applies (or reverses) sorting by that column, and an indicator
// ("▲"/"▼") shown only on whichever column the table is currently
// sorted by.
type sortHeader struct {
	Label     string
	Href      string
	Indicator string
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
			d = &domainSummary{Domain: domain, FirstSeen: e.TS, LastSeen: e.TS, protoSet: map[string]bool{}}
			byDomain[domain] = d
		}
		d.Visits++
		d.BytesIn += e.BytesIn
		d.BytesOut += e.BytesOut
		d.protoSet[e.Proto] = true
		if e.TS.Before(d.FirstSeen) {
			d.FirstSeen = e.TS
		}
		if e.TS.After(d.LastSeen) {
			d.LastSeen = e.TS
		}

		day := e.TS.Format("2006-01-02")
		dy := byDay[day]
		if dy == nil {
			dy = &daySummary{Day: day, FirstSeen: e.TS, LastSeen: e.TS, protoSet: map[string]bool{}}
			byDay[day] = dy
		}
		dy.Visits++
		dy.BytesIn += e.BytesIn
		dy.BytesOut += e.BytesOut
		dy.protoSet[e.Proto] = true
		if e.TS.Before(dy.FirstSeen) {
			dy.FirstSeen = e.TS
		}
		if e.TS.After(dy.LastSeen) {
			dy.LastSeen = e.TS
		}
	}

	var topDomains []domainSummary
	for _, d := range byDomain {
		d.Protocols = joinSortedProtocols(d.protoSet)
		topDomains = append(topDomains, *d)
	}
	sort.Slice(topDomains, func(i, j int) bool {
		return topDomains[i].BytesIn+topDomains[i].BytesOut > topDomains[j].BytesIn+topDomains[j].BytesOut
	})

	var timeline []daySummary
	for _, dy := range byDay {
		dy.Protocols = joinSortedProtocols(dy.protoSet)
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

func joinSortedProtocols(seen map[string]bool) string {
	protos := make([]string, 0, len(seen))
	for p := range seen {
		protos = append(protos, p)
	}
	sort.Strings(protos)
	return strings.Join(protos, ", ")
}

// domainColumns and dayColumns name every sortable column, in the order
// their header cells appear, mapping each to a less-than comparison
// over two rows -- "query key" -> ("display label", comparison). The
// same ordered-pairs shape for both tables so applySort's header-
// building logic doesn't need to know their columns are different.
type sortColumn[T any] struct {
	key   string
	label string
	less  func(a, b T) bool
}

var domainColumns = []sortColumn[domainSummary]{
	{"domain", "Domain", func(a, b domainSummary) bool { return a.Domain < b.Domain }},
	{"visits", "Visits", func(a, b domainSummary) bool { return a.Visits < b.Visits }},
	{"when", "When", func(a, b domainSummary) bool { return a.FirstSeen.Before(b.FirstSeen) }},
	{"downloaded", "Downloaded", func(a, b domainSummary) bool { return a.BytesIn < b.BytesIn }},
	{"uploaded", "Uploaded", func(a, b domainSummary) bool { return a.BytesOut < b.BytesOut }},
	{"protocol", "Protocol", func(a, b domainSummary) bool { return a.Protocols < b.Protocols }},
}

var dayColumns = []sortColumn[daySummary]{
	{"day", "Day", func(a, b daySummary) bool { return a.Day < b.Day }},
	{"visits", "Visits", func(a, b daySummary) bool { return a.Visits < b.Visits }},
	{"when", "When", func(a, b daySummary) bool { return a.FirstSeen.Before(b.FirstSeen) }},
	{"downloaded", "Downloaded", func(a, b daySummary) bool { return a.BytesIn < b.BytesIn }},
	{"uploaded", "Uploaded", func(a, b daySummary) bool { return a.BytesOut < b.BytesOut }},
	{"protocol", "Protocol", func(a, b daySummary) bool { return a.Protocols < b.Protocols }},
}

type timeRangeOption struct {
	key   string
	label string
}

// The presets behind the dashboard's Today/Yesterday/etc. links.
// "7d" is first in query-param terms (the pre-existing default), but
// listed here in the order it should read left to right.
var timeRangeOptions = []timeRangeOption{
	{"today", "Today"},
	{"yesterday", "Yesterday"},
	{"7d", "Last 7 days"},
	{"30d", "Last 30 days"},
	{"all", "All time"},
}

func rangeLabel(key string) string {
	for _, opt := range timeRangeOptions {
		if opt.key == key {
			return opt.label
		}
	}
	return key
}

// resolveTimeRange turns a `range` query param into a concrete
// [since, until) window, in UTC day boundaries. Plain arithmetic
// against the existing indexed (device_id, ts) column -- at a single
// family's traffic volume this is a cheap range scan either way, so a
// dedicated time-series store would be solving a problem this doesn't
// have yet; revisit only if event volume or query patterns actually
// make this scan show up as slow.
func resolveTimeRange(q url.Values) (since, until time.Time, key string) {
	key = q.Get("range")
	now := time.Now().UTC()
	// QueryEvents' upper bound is exclusive at one-second resolution;
	// padding "now" forward keeps an event timestamped in the same
	// second as this request from racing the boundary.
	nowPadded := now.Add(time.Minute)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)

	switch key {
	case "today":
		return today, nowPadded, key
	case "yesterday":
		return today.AddDate(0, 0, -1), today, key
	case "30d":
		return nowPadded.AddDate(0, 0, -30), nowPadded, key
	case "all":
		return time.Unix(0, 0).UTC(), nowPadded, key
	default:
		return nowPadded.AddDate(0, 0, -7), nowPadded, "7d"
	}
}

// buildRanges renders the clickable range links, carrying over
// whatever sort the user already had selected so switching the time
// window doesn't also silently reset how the tables are sorted.
func buildRanges(q url.Values, activeKey string) []rangeLink {
	links := make([]rangeLink, 0, len(timeRangeOptions))
	for _, opt := range timeRangeOptions {
		v := url.Values{}
		if opt.key != "7d" { // the default: omitting it keeps the URL plain
			v.Set("range", opt.key)
		}
		for _, k := range []string{"dsort", "ddir", "tsort", "tdir"} {
			if val := q.Get(k); val != "" {
				v.Set(k, val)
			}
		}
		href := "?"
		if encoded := v.Encode(); encoded != "" {
			href = "?" + encoded
		}
		links = append(links, rangeLink{Label: opt.label, Href: href, Active: opt.key == activeKey})
	}
	return links
}

// applySort reads this request's sort query params (dsort/ddir for the
// top-domains table, tsort/tdir for the timeline), sorts both of
// report's row slices in place, and fills in DomainHeaders/DayHeaders
// so the template can render each column as a link that applies it (or
// reverses it, if it's already the active column) without needing any
// sorting logic of its own.
func applySort(q url.Values, report *deviceReport) {
	dsort, ddir := sortParam(q, "dsort", "data", "ddir")
	sortRows(report.TopDomains, domainColumns, dsort, ddir,
		// "data" (the default) isn't its own column -- it's the
		// combined total this table was already sorted by before
		// per-column sorting existed, kept as the default so a plain
		// page load's order doesn't change.
		func(a, b domainSummary) bool { return a.BytesIn+a.BytesOut < b.BytesIn+b.BytesOut })
	report.DomainHeaders = buildHeaders(domainColumns, "dsort", "ddir", dsort, ddir, q, "tsort", "tdir")

	tsort, tdir := sortParam(q, "tsort", "day", "tdir")
	if tdir == "" {
		tdir = "desc" // the timeline's own prior default: most recent day first
	}
	sortRows(report.Timeline, dayColumns, tsort, tdir, nil)
	report.DayHeaders = buildHeaders(dayColumns, "tsort", "tdir", tsort, tdir, q, "dsort", "ddir")
}

// sortParam reads a column-name query param, defaulting it (and its
// companion direction param, left unset so each column picks its own
// sensible default direction below) when absent.
func sortParam(q url.Values, sortKey, defaultSort, dirKey string) (sort, dir string) {
	sort = q.Get(sortKey)
	if sort == "" {
		sort = defaultSort
	}
	dir = q.Get(dirKey)
	return sort, dir
}

func sortRows[T any](rows []T, columns []sortColumn[T], key, dir string, fallback func(a, b T) bool) {
	var less func(a, b T) bool
	for _, c := range columns {
		if c.key == key {
			less = c.less
			break
		}
	}
	if less == nil {
		if fallback == nil {
			return
		}
		less = fallback
	}
	if dir == "" {
		// Every column here reads most-naturally-first in descending
		// order on a first click (most visits, most bytes, latest
		// date/time) except the two purely alphabetic ones.
		if key == "domain" || key == "day" || key == "protocol" {
			dir = "asc"
		} else {
			dir = "desc"
		}
	}
	if dir == "desc" {
		sort.Slice(rows, func(i, j int) bool { return less(rows[j], rows[i]) })
	} else {
		sort.Slice(rows, func(i, j int) bool { return less(rows[i], rows[j]) })
	}
}

func buildHeaders[T any](
	columns []sortColumn[T], sortKey, dirKey, activeSort, activeDir string,
	q url.Values, otherSortKey, otherDirKey string,
) []sortHeader {
	headers := make([]sortHeader, 0, len(columns))
	for _, c := range columns {
		dir := "desc"
		indicator := ""
		if c.key == activeSort {
			indicator = "▼"
			if activeDir == "asc" {
				indicator = "▲"
				dir = "desc" // clicking again reverses it
			} else {
				dir = "asc"
			}
		} else if c.key == "domain" || c.key == "day" || c.key == "protocol" {
			dir = "asc"
		}

		v := url.Values{}
		v.Set(sortKey, c.key)
		v.Set(dirKey, dir)
		if other := q.Get(otherSortKey); other != "" {
			v.Set(otherSortKey, other)
		}
		if other := q.Get(otherDirKey); other != "" {
			v.Set(otherDirKey, other)
		}
		if rng := q.Get("range"); rng != "" {
			v.Set("range", rng)
		}
		headers = append(headers, sortHeader{Label: c.label, Href: "?" + v.Encode(), Indicator: indicator})
	}
	return headers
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

// style is shared across every template -- plain Go string
// concatenation into each template's <head>, not a template action,
// since it's static and never depends on page data.
const style = `<style>
  :root {
    color-scheme: light dark;
    --bg: #f7f7f9; --panel: #ffffff; --text: #1c1d21; --muted: #6b6f76;
    --border: #e4e4e8; --accent: #3a66db; --accent-soft: #eef2fd;
    --row-hover: #f2f4f9;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #16171a; --panel: #1e2024; --text: #e8e9ec; --muted: #9a9ea6;
      --border: #2d2f34; --accent: #6f93ec; --accent-soft: #232a3d;
      --row-hover: #26282e;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 2rem 1.25rem; background: var(--bg); color: var(--text);
    font: 15px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  .page { max-width: 960px; margin: 0 auto; }
  h1 { font-size: 1.5rem; margin: 0 0 .25rem; }
  h2 { font-size: 1rem; color: var(--muted); font-weight: 600;
       text-transform: uppercase; letter-spacing: .04em; margin: 2rem 0 .75rem; }
  .subtitle { color: var(--muted); margin: 0 0 1.5rem; }
  .panel {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    overflow: hidden;
  }
  table { width: 100%; border-collapse: collapse; font-size: .9rem; }
  th, td { padding: .55rem .75rem; text-align: left; white-space: nowrap; }
  th { background: var(--accent-soft); font-weight: 600; border-bottom: 1px solid var(--border); }
  th a { color: inherit; text-decoration: none; }
  th a:hover { text-decoration: underline; }
  tbody tr { border-top: 1px solid var(--border); }
  tbody tr:hover { background: var(--row-hover); }
  td:first-child { white-space: normal; word-break: break-word; }
  .empty { color: var(--muted); text-align: center; padding: 1.5rem; }
  .ranges { display: flex; gap: .4rem; margin-bottom: 1rem; flex-wrap: wrap; }
  .ranges a {
    padding: .3rem .7rem; border-radius: 999px; border: 1px solid var(--border);
    color: var(--text); text-decoration: none; font-size: .85rem; background: var(--panel);
  }
  .ranges a.active { background: var(--accent); border-color: var(--accent); color: #fff; }
  .pill {
    display: inline-block; padding: .1rem .5rem; border-radius: 999px;
    background: var(--accent-soft); color: var(--accent); font-size: .8rem;
  }
  a.button, button {
    display: inline-block; padding: .5rem 1rem; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel); color: var(--text); font: inherit; cursor: pointer; text-decoration: none;
  }
  a.button:hover, button:hover { background: var(--row-hover); }
  button.danger { color: #c0392b; border-color: #e0a89f; }
  button.danger:hover { background: #fdeeec; }
  input[type=text] {
    padding: .5rem .6rem; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel); color: var(--text); font: inherit;
  }
  form.inline { display: inline; }
  ul.devices { list-style: none; margin: 0; padding: 0; }
  ul.devices li {
    padding: .75rem 1rem; border-top: 1px solid var(--border);
  }
  ul.devices li:first-child { border-top: none; }
  ul.devices a { color: var(--accent); text-decoration: none; font-weight: 500; }
  ul.devices a:hover { text-decoration: underline; }
  .back { display: inline-block; margin-top: 1.5rem; color: var(--muted); text-decoration: none; }
  .back:hover { text-decoration: underline; }
  code { background: var(--accent-soft); padding: .1rem .35rem; border-radius: 5px; font-size: .9em; }
  .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 1rem;
             flex-wrap: wrap; margin-bottom: .5rem; }
</style>`

var indexTemplate = template.Must(template.New("index").Funcs(funcs).Parse(`
<!DOCTYPE html>
<html><head><title>karst-sentry</title>` + style + `</head>
<body><div class="page">
<h1>karst-sentry</h1>
<h2>Devices</h2>
<div class="panel">
<ul class="devices">
{{range .}}
  <li><a href="/devices/{{.ID}}">{{.Name}}</a> <span class="pill">enrolled {{.CreatedAt.Format "2006-01-02"}}</span></li>
{{else}}
  <li>No devices enrolled yet.</li>
{{end}}
</ul>
</div>
<h2>Enroll a new device</h2>
<form method="POST" action="/devices">
  <input type="text" name="name" placeholder="device name" required>
  <button type="submit">Enroll</button>
</form>
</div></body></html>
`))

var createdTemplate = template.Must(template.New("created").Parse(`
<!DOCTYPE html>
<html><head><title>Device enrolled</title>` + style + `</head>
<body><div class="page">
<h1>Device enrolled</h1>
<p>Name: {{.Name}}</p>
<p>ID: <code>{{.ID}}</code></p>
<p><strong>Token (shown once, not recoverable): <code>{{.Token}}</code></strong></p>
<p>Configure the agent with this ID and token.</p>
<a class="back" href="/">&larr; Back</a>
</div></body></html>
`))

var deviceTemplate = template.Must(template.New("device").Funcs(funcs).Parse(`
<!DOCTYPE html>
<html><head><title>{{.Device.Name}} - karst-sentry</title>` + style + `</head>
<body><div class="page">
<div class="toolbar">
  <div>
    <h1>{{.Device.Name}}</h1>
    <p class="subtitle">{{.RangeLabel}}: {{.TotalVisits}} visits.</p>
  </div>
  <form class="inline" method="POST" action="/devices/{{.Device.ID}}/clear"
        onsubmit="return confirm('Permanently delete all history for {{.Device.Name}}? This cannot be undone.');">
    <button type="submit" class="danger">Clear history</button>
  </form>
</div>

<div class="ranges">
{{range .Ranges}}<a href="{{.Href}}"{{if .Active}} class="active"{{end}}>{{.Label}}</a>{{end}}
</div>

<h2>Top domains by data transferred</h2>
<div class="panel">
<table>
<thead><tr>{{range .DomainHeaders}}<th><a href="{{.Href}}">{{.Label}}</a>{{if .Indicator}} {{.Indicator}}{{end}}</th>{{end}}</tr></thead>
<tbody>
{{range .TopDomains}}
<tr><td>{{.Domain}}</td><td>{{.Visits}}</td><td>{{span .FirstSeen .LastSeen "2006-01-02 15:04"}}</td><td>{{bytes .BytesIn}}</td><td>{{bytes .BytesOut}}</td><td>{{.Protocols}}</td></tr>
{{else}}
<tr><td colspan="6" class="empty">No activity in this window.</td></tr>
{{end}}
</tbody>
</table>
</div>

<h2>Timeline</h2>
<div class="panel">
<table>
<thead><tr>{{range .DayHeaders}}<th><a href="{{.Href}}">{{.Label}}</a>{{if .Indicator}} {{.Indicator}}{{end}}</th>{{end}}</tr></thead>
<tbody>
{{range .Timeline}}
<tr><td>{{.Day}}</td><td>{{.Visits}}</td><td>{{span .FirstSeen .LastSeen "15:04"}}</td><td>{{bytes .BytesIn}}</td><td>{{bytes .BytesOut}}</td><td>{{.Protocols}}</td></tr>
{{else}}
<tr><td colspan="6" class="empty">No activity in this window.</td></tr>
{{end}}
</tbody>
</table>
</div>

<a class="back" href="/">&larr; Back</a>
</div></body></html>
`))
