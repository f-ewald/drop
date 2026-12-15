package main

import (
	"bufio"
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
}

// Only these raster types are ever shown inline; everything else is a download.
var inlineTypes = map[string]bool{"image/jpeg": true, "image/png": true, "image/gif": true, "image/webp": true}

var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

type fileMeta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
	Inline      bool   `json:"inline"`
	UploadedAt  int64  `json:"uploaded_at"`
}

var errUnsupported = errors.New("file type not allowed")

// cleanName keeps only a display name: no path parts, no control characters.
func cleanName(s string) string {
	s = filepath.Base(strings.ReplaceAll(s, `\`, "/"))
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "")
	}
	if s == "" || s == "." || s == ".." || s == "/" {
		return "file"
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

func (a *app) handleUpload(w http.ResponseWriter, r *http.Request) {
	// One file per request: keeps every request under Cloudflare's body limit.
	r.Body = http.MaxBytesReader(w, r.Body, a.cfg.maxFile+(1<<20))
	if r.ContentLength > 0 && a.usedBytes()+r.ContentLength > a.cfg.quota {
		writeErr(w, http.StatusInsufficientStorage, "storage quota reached")
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "expected a multipart upload")
		return
	}
	var part *multipart.Part
	for {
		p, err := mr.NextPart()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "no file in upload")
			return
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
		writeErr(w, http.StatusUnsupportedMediaType, err.Error())
		return
	}

	tmp, err := os.CreateTemp(a.tmpDir(), "up-*")
	if err != nil {
		slog.Error("create temp", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	defer tmp.Close()

	size, err := io.Copy(tmp, io.LimitReader(br, a.cfg.maxFile+1))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "upload failed or too large")
		return
	}
	if size > a.cfg.maxFile {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("file is larger than %d MB", a.cfg.maxFile>>20))
		return
	}
	if err := tmp.Close(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}

	m := fileMeta{ID: fmt.Sprintf("%x", randomBytes(16)), Name: name, Size: size, ContentType: ctype, Inline: inline, UploadedAt: time.Now().Unix()}
	a.filesMu.Lock() // serialize so concurrent uploads can't jointly overshoot the quota
	defer a.filesMu.Unlock()
	if a.usedBytes()+size > a.cfg.quota {
		writeErr(w, http.StatusInsufficientStorage, "storage quota reached")
		return
	}
	if err := os.Rename(tmp.Name(), a.filePath(m.ID)); err != nil {
		slog.Error("rename upload", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	if _, err := a.db.Exec(`INSERT INTO files(id,name,size,content_type,inline,uploaded_at) VALUES(?,?,?,?,?,?)`,
		m.ID, m.Name, m.Size, m.ContentType, m.Inline, m.UploadedAt); err != nil {
		os.Remove(a.filePath(m.ID))
		slog.Error("insert file", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	slog.Info("uploaded", "id", m.ID, "name", m.Name, "size", m.Size)
	writeJSON(w, http.StatusCreated, m)
}

func (a *app) handleListFiles(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(`SELECT id,name,size,content_type,inline,uploaded_at FROM files ORDER BY uploaded_at DESC, id`)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	out := []fileMeta{}
	for rows.Next() {
		var m fileMeta
		if rows.Scan(&m.ID, &m.Name, &m.Size, &m.ContentType, &m.Inline, &m.UploadedAt) == nil {
			out = append(out, m)
		}
	}
	writeJSON(w, 200, map[string]any{"files": out, "used": a.usedBytes(), "quota": a.cfg.quota, "max_file": a.cfg.maxFile})
}

func (a *app) lookup(id string) (fileMeta, bool) {
	var m fileMeta
	if !idRe.MatchString(id) {
		return m, false
	}
	err := a.db.QueryRow(`SELECT id,name,size,content_type,inline,uploaded_at FROM files WHERE id=?`, id).
		Scan(&m.ID, &m.Name, &m.Size, &m.ContentType, &m.Inline, &m.UploadedAt)
	return m, err == nil
}

func (a *app) handleDownload(w http.ResponseWriter, r *http.Request) {
	m, ok := a.lookup(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	f, err := os.Open(a.filePath(m.ID))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()
	disp, ctype := "attachment", "application/octet-stream"
	if m.Inline && r.URL.Query().Get("download") != "1" {
		disp, ctype = "inline", m.ContentType
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Content-Disposition", mime.FormatMediaType(disp, map[string]string{"filename": m.Name}))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "private, no-store")
	http.ServeContent(w, r, "", time.Unix(m.UploadedAt, 0), f)
}

func (a *app) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	m, ok := a.lookup(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if _, err := a.db.Exec(`DELETE FROM files WHERE id=?`, m.ID); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	os.Remove(a.filePath(m.ID))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *app) filePath(id string) string { return filepath.Join(a.cfg.dataDir, "files", id) }
func (a *app) tmpDir() string            { return filepath.Join(a.cfg.dataDir, "tmp") }
