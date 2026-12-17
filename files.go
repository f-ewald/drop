package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// allowedExt maps a lowercase extension to the content type its first bytes
// must sniff as. "" means Go's sniffer can't tell (HEIC, MOV, ...), so the
// extension is trusted and the file is only ever served as a download.
var allowedExt = map[string]string{
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
	".gif": "image/gif", ".webp": "image/webp", ".pdf": "application/pdf",
	".zip": "application/zip", ".docx": "application/zip", ".xlsx": "application/zip", ".pptx": "application/zip",
	".txt": "text/plain", ".md": "text/plain", ".csv": "text/plain", ".json": "text/plain",
	".heic": "", ".heif": "", ".avif": "", ".mov": "", ".mp4": "", ".m4a": "", ".mp3": "", ".wav": "",
	".stl": "", // binary STL has an arbitrary 80-byte header: nothing to sniff
}

// Only these raster types are ever shown inline; everything else is a download.
var inlineTypes = map[string]bool{"image/jpeg": true, "image/png": true, "image/gif": true, "image/webp": true}

var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

const fileCols = `id,name,size,content_type,inline,uploaded_at,folder,published`

type fileMeta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
	Inline      bool   `json:"inline"`
	UploadedAt  int64  `json:"uploaded_at"`
	Folder      string `json:"folder"`
	Published   bool   `json:"published"`
}

type scanner interface{ Scan(dest ...any) error }

func scanFile(r scanner) (m fileMeta, err error) {
	err = r.Scan(&m.ID, &m.Name, &m.Size, &m.ContentType, &m.Inline, &m.UploadedAt, &m.Folder, &m.Published)
	return
}

var errUnsupported = errors.New("file type not allowed")

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// cleanName keeps only a display name: no path parts, no control characters.
func cleanName(s string) string {
	s = stripControl(filepath.Base(strings.ReplaceAll(s, `\`, "/")))
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "")
	}
	if s == "" || s == "." || s == ".." || s == "/" {
		return "file"
	}
	return s
}

// cleanFolder normalizes a single-level folder name; "" means no folder.
func cleanFolder(s string) string {
	s = strings.TrimSpace(stripControl(strings.NewReplacer("/", "-", `\`, "-").Replace(s)))
	if len(s) > 60 {
		s = strings.TrimSpace(strings.ToValidUTF8(s[:60], ""))
	}
	return s
}

// checkType enforces the extension allow-list and, where we can sniff, that
// the bytes agree with it (so a ".png" that is really HTML is refused).
func checkType(name string, head []byte) (ctype string, inline bool, err error) {
	want, ok := allowedExt[strings.ToLower(filepath.Ext(name))]
	if !ok {
		return "", false, errUnsupported
	}
	if want == "" {
		return "application/octet-stream", false, nil
	}
	got := http.DetectContentType(head)
	if !strings.HasPrefix(got, want) {
		return "", false, fmt.Errorf("%w: contents don't look like %s", errUnsupported, want)
	}
	return got, inlineTypes[want], nil
}

func (a *app) usedBytes() int64 {
	var n int64
	a.db.QueryRow(`SELECT COALESCE(SUM(size),0) FROM files`).Scan(&n)
	return n
}

type uploadErr struct {
	status int
	msg    string
}

func (e *uploadErr) Error() string { return e.msg }

func (a *app) handleUpload(w http.ResponseWriter, r *http.Request) {
	m, ue := a.receive(w, r, cleanFolder(r.URL.Query().Get("folder")), a.cfg.maxFile)
	a.countUpload("api", ue)
	if ue != nil {
		writeErr(w, ue.status, ue.msg)
		return
	}
	writeJSON(w, http.StatusCreated, m)
}

func (a *app) countUpload(source string, ue *uploadErr) {
	result := "ok"
	if ue != nil {
		result = map[int]string{415: "rejected_type", 413: "too_large", 507: "quota", 400: "bad_request"}[ue.status]
		if result == "" {
			result = "error"
		}
	}
	a.metrics.uploads.WithLabelValues(source, result).Inc()
}

// receive stores the single file in a multipart request and records it. It writes
// nothing to w itself (w is only needed for MaxBytesReader), so both the JSON API
// and the public upload-link form can turn a failure into their own response.
func (a *app) receive(w http.ResponseWriter, r *http.Request, folder string, maxFile int64) (fileMeta, *uploadErr) {
	fail := func(status int, msg string) (fileMeta, *uploadErr) {
		return fileMeta{}, &uploadErr{status, msg}
	}
	// One file per request: keeps every request under Cloudflare's body limit.
	r.Body = http.MaxBytesReader(w, r.Body, maxFile+(1<<20))
	if r.ContentLength > 0 && a.usedBytes()+r.ContentLength > a.cfg.quota {
		return fail(http.StatusInsufficientStorage, "storage quota reached")
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return fail(http.StatusBadRequest, "expected a multipart upload")
	}
	var part *multipart.Part
	for {
		p, err := mr.NextPart()
		if err != nil {
			return fail(http.StatusBadRequest, "no file in upload")
		}
		if p.FormName() == "file" && p.FileName() != "" {
			part = p
			break
		}
	}

	name := cleanName(part.FileName())
	br := bufio.NewReaderSize(part, 512)
	head, _ := br.Peek(512)
	ctype, inline, err := checkType(name, head)
	if err != nil {
		return fail(http.StatusUnsupportedMediaType, err.Error())
	}

	tmp, err := os.CreateTemp(a.tmpDir(), "up-*")
	if err != nil {
		slog.Error("create temp", "err", err)
		return fail(500, "internal error")
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	defer tmp.Close()

	size, err := io.Copy(tmp, io.LimitReader(br, maxFile+1))
	if err != nil {
		return fail(http.StatusRequestEntityTooLarge, "upload failed or too large")
	}
	if size > maxFile {
		return fail(http.StatusRequestEntityTooLarge, fmt.Sprintf("file is larger than %d MB", maxFile>>20))
	}
	if err := tmp.Close(); err != nil {
		return fail(500, "internal error")
	}

	m := fileMeta{ID: fmt.Sprintf("%x", randomBytes(16)), Name: name, Size: size, ContentType: ctype, Inline: inline,
		UploadedAt: time.Now().Unix(), Folder: folder}
	a.filesMu.Lock() // serialize so concurrent uploads can't jointly overshoot the quota
	defer a.filesMu.Unlock()
	if a.usedBytes()+size > a.cfg.quota {
		return fail(http.StatusInsufficientStorage, "storage quota reached")
	}
	if err := os.Rename(tmp.Name(), a.filePath(m.ID)); err != nil {
		slog.Error("rename upload", "err", err)
		return fail(500, "internal error")
	}
	if _, err := a.db.Exec(`INSERT INTO files(`+fileCols+`) VALUES(?,?,?,?,?,?,?,?)`,
		m.ID, m.Name, m.Size, m.ContentType, m.Inline, m.UploadedAt, m.Folder, m.Published); err != nil {
		os.Remove(a.filePath(m.ID))
		slog.Error("insert file", "err", err)
		return fail(500, "internal error")
	}
	a.metrics.uploadBytes.Add(float64(size))
	slog.Info("uploaded", "id", m.ID, "name", m.Name, "size", m.Size, "folder", m.Folder)
	return m, nil
}

func (a *app) handleListFiles(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(`SELECT ` + fileCols + ` FROM files ORDER BY uploaded_at DESC, id`)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	out := []fileMeta{}
	for rows.Next() {
		if m, err := scanFile(rows); err == nil {
			out = append(out, m)
		}
	}
	writeJSON(w, 200, map[string]any{"files": out, "used": a.usedBytes(), "quota": a.cfg.quota, "max_file": a.cfg.maxFile})
}

func (a *app) lookup(id string) (fileMeta, bool) {
	if !idRe.MatchString(id) {
		return fileMeta{}, false
	}
	m, err := scanFile(a.db.QueryRow(`SELECT `+fileCols+` FROM files WHERE id=?`, id))
	return m, err == nil
}

// serveFile writes a stored file with the hardening headers every download shares.
// Only safe raster images are shown inline, and only when allowInline is set.
func (a *app) serveFile(w http.ResponseWriter, r *http.Request, m fileMeta, allowInline bool, cache string) {
	f, err := os.Open(a.filePath(m.ID))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()
	disp, ctype := "attachment", "application/octet-stream"
	if m.Inline && allowInline {
		disp, ctype = "inline", m.ContentType
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Content-Disposition", mime.FormatMediaType(disp, map[string]string{"filename": m.Name}))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", cache)
	h.Set("X-Robots-Tag", "noindex")
	http.ServeContent(w, r, "", time.Unix(m.UploadedAt, 0), f)
}

func (a *app) handleDownload(w http.ResponseWriter, r *http.Request) {
	m, ok := a.lookup(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	a.metrics.downloads.WithLabelValues("private").Inc()
	a.serveFile(w, r, m, r.URL.Query().Get("download") != "1", "private, no-store")
}

// handlePublic serves a published file to anyone with its unguessable link.
// The name segment is cosmetic (it makes the URL read well and keeps the extension).
func (a *app) handlePublic(w http.ResponseWriter, r *http.Request) {
	m, ok := a.lookup(r.PathValue("id"))
	if !ok || !m.Published {
		http.NotFound(w, r)
		return
	}
	a.metrics.downloads.WithLabelValues("public").Inc()
	// Short cache: unpublishing should take effect within about a minute, even behind Cloudflare.
	a.serveFile(w, r, m, true, "public, max-age=60")
}

// handlePatchFile renames, moves and/or publishes / unpublishes a file.
func (a *app) handlePatchFile(w http.ResponseWriter, r *http.Request) {
	m, ok := a.lookup(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	var in struct {
		Name      *string `json:"name"`
		Folder    *string `json:"folder"`
		Published *bool   `json:"published"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if in.Name != nil {
		name := cleanName(strings.TrimSpace(*in.Name))
		// The bytes were checked against the original extension, so it can't change.
		if strings.TrimSpace(*in.Name) == "" || !strings.EqualFold(filepath.Ext(name), filepath.Ext(m.Name)) {
			writeErr(w, http.StatusBadRequest, "name can't be empty or change the extension ("+filepath.Ext(m.Name)+")")
			return
		}
		m.Name = name
	}
	if in.Folder != nil {
		m.Folder = cleanFolder(*in.Folder)
	}
	if in.Published != nil {
		m.Published = *in.Published
	}
	if _, err := a.db.Exec(`UPDATE files SET name=?, folder=?, published=? WHERE id=?`, m.Name, m.Folder, m.Published, m.ID); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, m)
}

func (a *app) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	m, ok := a.lookup(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	// Links die with the file.
	a.db.Exec(`DELETE FROM shares WHERE file_id=?`, m.ID)
	if _, err := a.db.Exec(`DELETE FROM files WHERE id=?`, m.ID); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	os.Remove(a.filePath(m.ID))
	os.Remove(a.thumbPath(m.ID))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *app) filePath(id string) string { return filepath.Join(a.cfg.dataDir, "files", id) }
func (a *app) tmpDir() string            { return filepath.Join(a.cfg.dataDir, "tmp") }
