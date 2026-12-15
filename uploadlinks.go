package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// An upload link is a pre-signed, single-use invitation for someone without a
// passkey to send you exactly one file. They see a plain form; they never see
// your files, other links or anything else. The file lands in a private folder.

const (
	defaultInbox   = "Inbox"
	claimTimeout   = 10 * time.Minute // a stuck "uploading" claim is reusable after this
	maxNoteLen     = 100
	stateOpen      = 0
	stateUploading = 1
	stateReceived  = 2
)

type uploadLink struct {
	ID        string `json:"id"`
	Note      string `json:"note"`
	Folder    string `json:"folder"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	MaxBytes  int64  `json:"max_bytes"`
	State     string `json:"state"` // open | uploading | received
	FileName  string `json:"file_name,omitempty"`
}

func stateName(s int) string {
	return map[int]string{stateOpen: "open", stateUploading: "uploading", stateReceived: "received"}[s]
}

func (a *app) handleCreateUploadLink(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Hours  int    `json:"hours"`
		MaxMB  int    `json:"max_mb"`
		Folder string `json:"folder"`
		Note   string `json:"note"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	maxMB := int(a.cfg.maxFile >> 20)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Hours < 1 || in.Hours > maxShareHours ||
		in.MaxMB < 0 || in.MaxMB > maxMB {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("hours must be 1-%d and max size 1-%d MB", maxShareHours, maxMB))
		return
	}
	if in.MaxMB == 0 {
		in.MaxMB = maxMB
	}
	folder := cleanFolder(in.Folder)
	if folder == "" {
		folder = defaultInbox
	}
	note := strings.TrimSpace(stripControl(in.Note))
	if len(note) > maxNoteLen {
		note = strings.TrimSpace(strings.ToValidUTF8(note[:maxNoteLen], ""))
	}
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	now := time.Now()
	l := uploadLink{ID: fmt.Sprintf("%x", randomBytes(8)), Note: note, Folder: folder, CreatedAt: now.Unix(),
		ExpiresAt: now.Add(time.Duration(in.Hours) * time.Hour).Unix(), MaxBytes: int64(in.MaxMB) << 20, State: "open"}
	if _, err := a.db.Exec(`INSERT INTO upload_links(id,token_hash,created_at,expires_at,max_bytes,folder,note) VALUES(?,?,?,?,?,?,?)`,
		l.ID, hash([]byte(token)), l.CreatedAt, l.ExpiresAt, l.MaxBytes, l.Folder, l.Note); err != nil {
		slog.Error("insert upload link", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	a.metrics.linksCreated.Inc()
	writeJSON(w, http.StatusCreated, map[string]any{"link": l, "path": "/u/" + token})
}

func (a *app) handleListUploadLinks(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(`SELECT l.id,l.note,l.folder,l.created_at,l.expires_at,l.max_bytes,l.state,COALESCE(f.name,'')
		FROM upload_links l LEFT JOIN files f ON f.id=l.file_id WHERE l.expires_at>? ORDER BY l.created_at DESC`, time.Now().Unix())
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	out := []uploadLink{}
	for rows.Next() {
		var l uploadLink
		var st int
		if rows.Scan(&l.ID, &l.Note, &l.Folder, &l.CreatedAt, &l.ExpiresAt, &l.MaxBytes, &st, &l.FileName) == nil {
			l.State = stateName(st)
			out = append(out, l)
		}
	}
	writeJSON(w, 200, out)
}

func (a *app) handleRevokeUploadLink(w http.ResponseWriter, r *http.Request) {
	res, err := a.db.Exec(`DELETE FROM upload_links WHERE id=?`, r.PathValue("id"))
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

// ---- public side: /u/{token} ----

var uploadPage = template.Must(template.New("upload").Parse(pageHead + `
{{if .OK}}<h1>Send a file</h1>
{{if .Note}}<p>{{.Note}}</p>{{end}}
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<p>One file, up to {{.MaxMB}} MB. This link expires {{.Expires}} and works once.</p>
<form method="post" enctype="multipart/form-data" action="{{.Action}}">
<input type="file" name="file" required><button type="submit">Upload</button></form>
{{else if .Done}}<h1>Thanks, file received</h1><p>{{.Name}} was sent. You can close this page.</p>
{{else}}<h1>This link is no longer available</h1><p>It may have expired, already been used, or been revoked.</p>{{end}}
` + pageTail))

type uploadPageData struct {
	Title, Note, Error, Expires, Action, Name string
	OK, Done                                  bool
	MaxMB                                     int64
}

// openLink looks up a link that can still take a file. busy reports one that exists
// and is unexpired but has another upload in flight.
func (a *app) openLink(token string) (l uploadLink, state int, ok bool) {
	var st int
	var claimed int64
	err := a.db.QueryRow(`SELECT id,note,folder,expires_at,max_bytes,state,claimed_at FROM upload_links
		WHERE token_hash=? AND expires_at>? AND state<?`, hash([]byte(token)), time.Now().Unix(), stateReceived).
		Scan(&l.ID, &l.Note, &l.Folder, &l.ExpiresAt, &l.MaxBytes, &st, &claimed)
	if err != nil {
		return l, 0, false
	}
	if st == stateUploading && time.Since(time.Unix(claimed, 0)) > claimTimeout {
		st = stateOpen // abandoned mid-upload: treat as open again
	}
	return l, st, true
}

func (a *app) renderUpload(w http.ResponseWriter, status int, d uploadPageData) {
	pageHeaders(w)
	w.WriteHeader(status)
	if d.Title == "" {
		d.Title = "Send a file"
	}
	uploadPage.Execute(w, d)
}

func pageFor(l uploadLink, token, errMsg string) uploadPageData {
	return uploadPageData{OK: true, Note: l.Note, Error: errMsg, MaxMB: l.MaxBytes >> 20, Action: "/u/" + token,
		Expires: time.Unix(l.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC")}
}

func (a *app) handleUploadPage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	l, st, ok := a.openLink(token)
	if !ok {
		a.renderUpload(w, http.StatusNotFound, uploadPageData{Title: "Link unavailable"})
		return
	}
	msg := ""
	if st == stateUploading {
		msg = "Another upload through this link is in progress. If that was you, wait a few minutes and try again."
	}
	a.renderUpload(w, 200, pageFor(l, token, msg))
}

func (a *app) handleUploadSubmit(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	l, _, ok := a.openLink(token)
	if !ok {
		a.renderUpload(w, http.StatusNotFound, uploadPageData{Title: "Link unavailable"})
		return
	}
	// Claim atomically so two simultaneous submissions can't both succeed. The
	// claim is released again if the upload fails, so a rejected file doesn't burn the link.
	now := time.Now().Unix()
	res, err := a.db.Exec(`UPDATE upload_links SET state=?, claimed_at=? WHERE token_hash=? AND expires_at>? AND
		(state=? OR (state=? AND claimed_at<?))`, stateUploading, now, hash([]byte(token)), now,
		stateOpen, stateUploading, now-int64(claimTimeout.Seconds()))
	if err != nil {
		a.renderUpload(w, 500, pageFor(l, token, "Something went wrong. Try again."))
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		a.renderUpload(w, http.StatusConflict, pageFor(l, token, "Another upload through this link is in progress. Wait a few minutes and try again."))
		return
	}
	maxFile := min(l.MaxBytes, a.cfg.maxFile)
	m, ue := a.receive(w, r, l.Folder, maxFile)
	a.countUpload("link", ue)
	if ue != nil {
		a.db.Exec(`UPDATE upload_links SET state=?, claimed_at=0 WHERE token_hash=? AND state=?`, stateOpen, hash([]byte(token)), stateUploading)
		msg := ue.msg
		if ue.status == http.StatusInternalServerError {
			msg = "Something went wrong. Try again."
		}
		a.renderUpload(w, ue.status, pageFor(l, token, msg))
		return
	}
	a.db.Exec(`UPDATE upload_links SET state=?, file_id=? WHERE token_hash=?`, stateReceived, m.ID, hash([]byte(token)))
	slog.Info("file received via upload link", "link", l.ID, "file", m.ID)
	a.renderUpload(w, 200, uploadPageData{Done: true, Name: m.Name, Title: "File received"})
}
