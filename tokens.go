package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Upload tokens let scripts and phone Shortcuts add files without a passkey.
// They can do exactly one thing: POST /api/files. They cannot list, read or delete.
const tokenPrefix = "drop_"

func (a *app) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	json.NewDecoder(r.Body).Decode(&in)
	name := cleanFolder(in.Name)
	if name == "" {
		name = "Upload token"
	}
	token := tokenPrefix + base64.RawURLEncoding.EncodeToString(randomBytes(32))
	id := fmt.Sprintf("%x", randomBytes(8))
	if _, err := a.db.Exec(`INSERT INTO tokens(id,name,hash,created_at) VALUES(?,?,?,?)`,
		id, name, hash([]byte(token)), time.Now().Unix()); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	// The plaintext is shown exactly once; only its hash is stored.
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": name, "token": token})
}

func (a *app) handleListTokens(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(`SELECT id,name,created_at,last_used_at FROM tokens ORDER BY created_at`)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name string
		var created, used int64
		if rows.Scan(&id, &name, &created, &used) == nil {
			out = append(out, map[string]any{"id": id, "name": name, "created_at": created, "last_used_at": used})
		}
	}
	writeJSON(w, 200, out)
}

func (a *app) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	res, err := a.db.Exec(`DELETE FROM tokens WHERE id=?`, r.PathValue("id"))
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

// bearerOK reports whether the request carries a valid upload token.
func (a *app) bearerOK(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	tok, found := strings.CutPrefix(h, "Bearer ")
	if !found || !strings.HasPrefix(tok, tokenPrefix) {
		return false
	}
	res, err := a.db.Exec(`UPDATE tokens SET last_used_at=? WHERE hash=?`, time.Now().Unix(), hash([]byte(tok)))
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// requireUploader accepts a signed-in session or an upload token.
func (a *app) requireUploader(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authed(r) && !a.bearerOK(r) {
			writeErr(w, http.StatusUnauthorized, "sign in or use an upload token")
			return
		}
		h(w, r)
	}
}
