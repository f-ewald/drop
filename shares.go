package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"time"
)

const (
	maxShareHours     = 24 * 90
	maxShareDownloads = 10000
)

type shareMeta struct {
	ID           string `json:"id"`
	FileID       string `json:"file_id"`
	FileName     string `json:"file_name"`
	CreatedAt    int64  `json:"created_at"`
	ExpiresAt    int64  `json:"expires_at"`
	MaxDownloads int    `json:"max_downloads"` // 0 = unlimited
	Downloads    int    `json:"downloads"`
}

// liveShare is the SQL condition for "still usable".
const liveShare = `s.expires_at>? AND (s.max_downloads=0 OR s.downloads<s.max_downloads)`

func (a *app) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	m, ok := a.lookup(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	var in struct {
		Hours        int `json:"hours"`
		MaxDownloads int `json:"max_downloads"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil ||
		in.Hours < 1 || in.Hours > maxShareHours || in.MaxDownloads < 0 || in.MaxDownloads > maxShareDownloads {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("hours must be 1-%d and downloads 0-%d", maxShareHours, maxShareDownloads))
		return
	}
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	now := time.Now()
	s := shareMeta{ID: fmt.Sprintf("%x", randomBytes(8)), FileID: m.ID, FileName: m.Name, CreatedAt: now.Unix(),
		ExpiresAt: now.Add(time.Duration(in.Hours) * time.Hour).Unix(), MaxDownloads: in.MaxDownloads}
	// Only the hash is stored, so a leaked database doesn't leak working links.
	if _, err := a.db.Exec(`INSERT INTO shares(id,token_hash,file_id,created_at,expires_at,max_downloads) VALUES(?,?,?,?,?,?)`,
		s.ID, hash([]byte(token)), s.FileID, s.CreatedAt, s.ExpiresAt, s.MaxDownloads); err != nil {
		slog.Error("insert share", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	a.metrics.sharesCreated.Inc()
	writeJSON(w, http.StatusCreated, map[string]any{"share": s, "path": "/s/" + token})
}

func (a *app) handleListShares(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(`SELECT s.id,s.file_id,f.name,s.created_at,s.expires_at,s.max_downloads,s.downloads
		FROM shares s JOIN files f ON f.id=s.file_id WHERE `+liveShare+` ORDER BY s.created_at DESC`, time.Now().Unix())
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	out := []shareMeta{}
	for rows.Next() {
		var s shareMeta
		if rows.Scan(&s.ID, &s.FileID, &s.FileName, &s.CreatedAt, &s.ExpiresAt, &s.MaxDownloads, &s.Downloads) == nil {
			out = append(out, s)
		}
	}
	writeJSON(w, 200, out)
}

func (a *app) handleRevokeShare(w http.ResponseWriter, r *http.Request) {
	res, err := a.db.Exec(`DELETE FROM shares WHERE id=?`, r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- public side: /s/{token} ----

func (a *app) shareFor(token string) (shareMeta, fileMeta, bool) {
	var s shareMeta
	err := a.db.QueryRow(`SELECT s.id,s.file_id,s.created_at,s.expires_at,s.max_downloads,s.downloads
		FROM shares s WHERE s.token_hash=? AND `+liveShare, hash([]byte(token)), time.Now().Unix()).
		Scan(&s.ID, &s.FileID, &s.CreatedAt, &s.ExpiresAt, &s.MaxDownloads, &s.Downloads)
	if err != nil {
		return s, fileMeta{}, false
	}
	m, ok := a.lookup(s.FileID)
	s.FileName = m.Name
	return s, m, ok
}

// pageHead/pageTail frame the small server-rendered pages strangers see (share and
// upload links). They are plain HTML with no script, so the app's strict CSP holds.
const pageHead = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>{{.Title}}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<style>
body{margin:0;min-height:100svh;background:#f0f0f0;color:#17160f;font:14px/1.5 "Space Mono",ui-monospace,SFMono-Regular,Menlo,monospace;display:grid;place-items:center;padding:1rem}
main{background:#fff;border:1.5px solid #8f8f8c;padding:1.5rem;max-width:30rem;width:100%}
.logo{display:block;width:2rem;height:2rem;margin-bottom:1rem}
h1{font-size:1rem;margin:0 0 .25rem;word-break:break-all}
p{margin:.25rem 0;color:#686763}
p.err{color:#b91c1c}
input[type=file]{display:block;width:100%;margin-top:1rem;font:inherit}
button{margin-top:1rem;font:inherit;background:#17160f;color:#fff;border:1.5px solid #17160f;padding:.5rem 1rem;cursor:pointer}
button:hover{background:#2f3bff;border-color:#2f3bff}
</style></head><body><main><img class="logo" src="/favicon.svg" alt="drop">`

const pageTail = `</main></body></html>`

// pageHeaders: no-store + noindex, and Referrer-Policy same-origin rather than the
// site-wide no-referrer, because browsers send "Origin: null" on a form POST under
// no-referrer, which the CSRF check would (rightly) refuse.
func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Robots-Tag", "noindex")
}

var landing = template.Must(template.New("landing").Parse(pageHead + `
{{if .OK}}<h1>{{.Name}}</h1>
<p>{{.Size}}</p>
<p>Link expires {{.Expires}}{{if .Limited}}, {{.Left}} download{{if ne .Left 1}}s{{end}} left{{end}}.</p>
<form method="post" action="{{.Action}}"><button type="submit">Download</button></form>
{{else}}<h1>This link is no longer available</h1><p>It may have expired, reached its download limit, or been revoked.</p>{{end}}
` + pageTail))

type landingData struct {
	Title   string
	OK      bool
	Name    string
	Size    string
	Expires string
	Limited bool
	Left    int
	Action  string
}

func (a *app) handleShareLanding(w http.ResponseWriter, r *http.Request) {
	pageHeaders(w)
	token := r.PathValue("token")
	s, m, ok := a.shareFor(token)
	d := landingData{Title: "Link unavailable"}
	if ok {
		d = landingData{Title: m.Name, OK: true, Name: m.Name, Size: formatSize(m.Size),
			Expires: time.Unix(s.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC"),
			Limited: s.MaxDownloads > 0, Left: s.MaxDownloads - s.Downloads, Action: "/s/" + token + "/download"}
	} else {
		w.WriteHeader(http.StatusNotFound)
	}
	landing.Execute(w, d)
}

// handleShareDownload is POST-only so link previewers and prefetchers (which only
// GET) can't use up a limited link. The counter is bumped atomically *before*
// serving, so concurrent requests can't overshoot the limit.
func (a *app) handleShareDownload(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	_, m, ok := a.shareFor(token)
	if !ok {
		http.NotFound(w, r)
		return
	}
	res, err := a.db.Exec(`UPDATE shares AS s SET downloads=downloads+1 WHERE s.token_hash=? AND `+liveShare,
		hash([]byte(token)), time.Now().Unix())
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		http.NotFound(w, r)
		return
	}
	a.metrics.downloads.WithLabelValues("share").Inc()
	a.serveFile(w, r, m, false, "private, no-store")
}

func formatSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 3; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}
