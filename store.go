package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS credentials (
  id BLOB PRIMARY KEY, name TEXT NOT NULL, data TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (
  hash BLOB PRIMARY KEY, expires_at INTEGER NOT NULL, remember INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS enroll_codes (hash BLOB PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, size INTEGER NOT NULL,
  content_type TEXT NOT NULL, inline INTEGER NOT NULL, uploaded_at INTEGER NOT NULL);
`

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	_, err = db.Exec(schema)
	return db, err
}

func hash(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing means the host is broken
	}
	return b
}

// owner is the single account. Its WebAuthn user handle is random and stays
// fixed once created, so passkeys remain valid across restarts.
type owner struct {
	id    []byte
	creds []webauthn.Credential
}

func (o *owner) WebAuthnID() []byte                         { return o.id }
func (o *owner) WebAuthnName() string                       { return "owner" }
func (o *owner) WebAuthnDisplayName() string                { return "Drop owner" }
func (o *owner) WebAuthnCredentials() []webauthn.Credential { return o.creds }

func (a *app) loadOwner() (*owner, error) {
	var id []byte
	err := a.db.QueryRow(`SELECT value FROM meta WHERE key='user_handle'`).Scan(&id)
	if err == sql.ErrNoRows {
		id = randomBytes(32)
		// OR IGNORE + re-read: two concurrent first calls must agree on one handle.
		if _, err = a.db.Exec(`INSERT OR IGNORE INTO meta(key,value) VALUES('user_handle',?)`, id); err != nil {
			return nil, err
		}
		err = a.db.QueryRow(`SELECT value FROM meta WHERE key='user_handle'`).Scan(&id)
	}
	if err != nil {
		return nil, err
	}
	rows, err := a.db.Query(`SELECT data FROM credentials ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	o := &owner{id: id}
	for rows.Next() {
		var data string
		var c webauthn.Credential
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return nil, err
		}
		o.creds = append(o.creds, c)
	}
	return o, rows.Err()
}

func (a *app) saveCredential(c *webauthn.Credential, name string) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = a.db.Exec(`INSERT INTO credentials(id,name,data,created_at) VALUES(?,?,?,?)`,
		c.ID, name, string(data), time.Now().Unix())
	return err
}

// touchCredential stores the updated sign counter / flags from a login.
func (a *app) touchCredential(c *webauthn.Credential) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = a.db.Exec(`UPDATE credentials SET data=?, last_used_at=? WHERE id=?`,
		string(data), time.Now().Unix(), c.ID)
	return err
}

func (a *app) cleanup() {
	now := time.Now().Unix()
	a.db.Exec(`DELETE FROM sessions WHERE expires_at<?`, now)
	a.db.Exec(`DELETE FROM enroll_codes WHERE expires_at<?`, now)
}
