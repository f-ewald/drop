package main

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	cookieName   = "__Host-drop"
	codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // no 0/O/1/I/L
	codeLen      = 10
	codeTTL      = 15 * time.Minute
	ceremonyTTL  = 5 * time.Minute
	maxAuthBody  = 64 << 10
)

// ---- one-time enrollment codes (minted on the host or from a signed-in session) ----

func (a *app) newEnrollCode() (string, time.Time, error) {
	code := make([]byte, 0, codeLen)
	for len(code) < codeLen {
		for _, b := range randomBytes(codeLen) {
			if b < 248 && len(code) < codeLen { // 248 = 31*8: rejection sampling, no modulo bias
				code = append(code, codeAlphabet[int(b)%len(codeAlphabet)])
			}
		}
	}
	exp := time.Now().Add(codeTTL)
	_, err := a.db.Exec(`INSERT INTO enroll_codes(hash,expires_at) VALUES(?,?)`, hash(code), exp.Unix())
	s := string(code)
	return s[:5] + "-" + s[5:], exp, err
}

func normalizeCode(s string) []byte {
	var b []byte
	for _, c := range strings.ToUpper(s) {
		if strings.ContainsRune(codeAlphabet, c) {
			b = append(b, byte(c))
		}
	}
	return hash(b)
}

func (a *app) codeValid(h []byte) bool {
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM enroll_codes WHERE hash=? AND expires_at>?`, h, time.Now().Unix()).Scan(&n)
	return n == 1
}

// consumeCode is the single-use gate: only one caller can delete the row.
func (a *app) consumeCode(h []byte) bool {
	res, err := a.db.Exec(`DELETE FROM enroll_codes WHERE hash=? AND expires_at>?`, h, time.Now().Unix())
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// ---- in-flight WebAuthn ceremonies (memory only: a restart just aborts them) ----

type ceremony struct {
	sd   webauthn.SessionData
	code []byte // enrollment code hash, nil when started from a signed-in session
	exp  time.Time
}

type ceremonyStore struct {
	mu sync.Mutex
	m  map[string]ceremony
}

func (s *ceremonyStore) put(c ceremony) string {
	id := base64.RawURLEncoding.EncodeToString(randomBytes(18))
	c.exp = time.Now().Add(ceremonyTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]ceremony{}
	}
	s.m[id] = c
	return id
}

// take is single-use so a captured ceremony id can't be replayed.
func (s *ceremonyStore) take(id string) (ceremony, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[id]
	delete(s.m, id)
	return c, ok && time.Now().Before(c.exp)
}

func (s *ceremonyStore) sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.m {
		if time.Now().After(c.exp) {
			delete(s.m, id)
		}
	}
}

// ---- rate limiting (fixed window, in memory) ----

type limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	m      map[string]*struct {
		n     int
		reset time.Time
	}
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{limit: limit, window: window, m: map[string]*struct {
		n     int
		reset time.Time
	}{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	e := l.m[key]
	if e == nil || now.After(e.reset) {
		e = &struct {
			n     int
			reset time.Time
		}{reset: now.Add(l.window)}
		l.m[key] = e
	}
	e.n++
	return e.n <= l.limit
}

func (l *limiter) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, e := range l.m {
		if time.Now().After(e.reset) {
			delete(l.m, k)
		}
	}
}

// clientIP prefers Cloudflare's header; on the LAN path it can be spoofed, which
// only lets a LAN client dodge its own rate limit.
func clientIP(r *http.Request) string {
	if ip := r.Header.Get("Cf-Connecting-Ip"); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// throttle limits the unauthenticated auth endpoints per client and globally.
func (a *app) throttle(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.perIP.allow(clientIP(r)) || !a.global.allow("all") {
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "too many attempts, try again in a minute")
			return
		}
		h(w, r)
	}
}

// ---- sessions ----

func (a *app) newSession(w http.ResponseWriter, remember bool) error {
	ttl := a.cfg.sessionTTL
	if remember {
		ttl = a.cfg.rememberTTL
	}
	token := randomBytes(32)
	exp := time.Now().Add(ttl)
	rem := 0
	if remember {
		rem = 1
	}
	if _, err := a.db.Exec(`INSERT INTO sessions(hash,expires_at,remember) VALUES(?,?,?)`, hash(token), exp.Unix(), rem); err != nil {
		return err
	}
	c := &http.Cookie{
		Name: cookieName, Value: base64.RawURLEncoding.EncodeToString(token), Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
	// Remembered sessions get a persistent cookie; short ones die with the browser.
	if remember {
		c.Expires = exp
	}
	http.SetCookie(w, c)
	return nil
}

func sessionHash(r *http.Request) []byte {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		return nil
	}
	return hash(raw)
}

// session reports whether the request has a live session and whether it is
// "trusted", i.e. signed in with "Remember this device" ticked.
func (a *app) session(r *http.Request) (ok, trusted bool) {
	h := sessionHash(r)
	if h == nil {
		return false, false
	}
	var exp int64
	var remember bool
	if a.db.QueryRow(`SELECT expires_at,remember FROM sessions WHERE hash=?`, h).Scan(&exp, &remember) != nil {
		return false, false
	}
	ok = time.Now().Unix() < exp
	return ok, ok && remember
}

func (a *app) authed(r *http.Request) bool { ok, _ := a.session(r); return ok }

// requireTrusted guards what a stolen or borrowed session must not be able to do:
// add passkeys, mint enrollment codes, manage upload tokens. A public computer's
// short session can still upload, browse and share, but can't make itself permanent.
func (a *app) requireTrusted(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ok, trusted := a.session(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "sign in required")
			return
		}
		if !trusted {
			writeErr(w, http.StatusForbidden, "sign in with \"Remember this device\" on a device you own to do this")
			return
		}
		h(w, r)
	}
}

func (a *app) require(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authed(r) {
			writeErr(w, http.StatusUnauthorized, "sign in required")
			return
		}
		h(w, r)
	}
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ---- handlers ----

func (a *app) handleSession(w http.ResponseWriter, r *http.Request) {
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM credentials`).Scan(&n)
	ok, trusted := a.session(r)
	writeJSON(w, 200, map[string]any{"authenticated": ok, "trusted": trusted, "enrolled": n > 0})
}

func (a *app) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code string }
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	json.NewDecoder(r.Body).Decode(&in) // empty body is fine for signed-in users

	c := ceremony{}
	if ok, trusted := a.session(r); !ok {
		c.code = normalizeCode(in.Code)
		if !a.codeValid(c.code) {
			writeErr(w, http.StatusForbidden, "that enrollment code is invalid or expired")
			return
		}
	} else if !trusted {
		writeErr(w, http.StatusForbidden, "sign in with \"Remember this device\" on a device you own to add a passkey")
		return
	}
	o, err := a.loadOwner()
	if err != nil {
		slog.Error("load owner", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	creation, sd, err := a.wa.BeginRegistration(o,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired, // a passkey, not a per-site key
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(webauthn.Credentials(o.creds).CredentialDescriptors()),
	)
	if err != nil {
		slog.Error("begin registration", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	c.sd = *sd
	writeJSON(w, 200, map[string]any{"id": a.ceremonies.put(c), "options": creation.Response})
}

func (a *app) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := a.ceremonies.take(r.URL.Query().Get("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "registration expired, start again")
		return
	}
	// A ceremony started with a code can only finish without a session (and vice
	// versa), so a stolen ceremony id can't be completed from the other side.
	ok, trusted := a.session(r)
	if (c.code == nil) != ok || (c.code == nil && !trusted) {
		writeErr(w, http.StatusForbidden, "not allowed")
		return
	}
	o, err := a.loadOwner()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	cred, err := a.wa.FinishRegistration(o, c.sd, r)
	if err != nil {
		slog.Warn("finish registration", "err", err)
		writeErr(w, http.StatusBadRequest, "passkey registration failed")
		return
	}
	if c.code != nil && !a.consumeCode(c.code) {
		writeErr(w, http.StatusForbidden, "that enrollment code was already used")
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	if err := a.saveCredential(cred, name); err != nil {
		slog.Error("save credential", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	if c.code != nil { // first enrollment on this device: sign in right away
		if err := a.newSession(w, r.URL.Query().Get("remember") == "1"); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
	}
	a.metrics.enrollments.Inc()
	slog.Info("passkey registered", "name", name)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *app) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	assertion, sd, err := a.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		slog.Error("begin login", "err", err)
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"id": a.ceremonies.put(ceremony{sd: *sd}), "options": assertion.Response})
}

func (a *app) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := a.ceremonies.take(r.URL.Query().Get("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "sign-in expired, start again")
		return
	}
	o, err := a.loadOwner()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		if subtle.ConstantTimeCompare(userHandle, o.id) != 1 {
			return nil, errors.New("unknown user handle")
		}
		return o, nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
	_, cred, err := a.wa.FinishPasskeyLogin(handler, c.sd, r)
	if err != nil {
		a.metrics.logins.WithLabelValues("failed").Inc()
		slog.Warn("finish login", "err", err, "ip", clientIP(r))
		writeErr(w, http.StatusUnauthorized, "passkey sign-in failed")
		return
	}
	if cred.Authenticator.CloneWarning {
		a.metrics.logins.WithLabelValues("failed").Inc()
		slog.Error("credential counter went backwards, refusing", "ip", clientIP(r))
		writeErr(w, http.StatusUnauthorized, "passkey sign-in failed")
		return
	}
	if err := a.touchCredential(cred); err != nil {
		slog.Error("touch credential", "err", err)
	}
	if err := a.newSession(w, r.URL.Query().Get("remember") == "1"); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	a.metrics.logins.WithLabelValues("ok").Inc()
	slog.Info("signed in", "ip", clientIP(r))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *app) handleLogout(w http.ResponseWriter, r *http.Request) {
	if h := sessionHash(r); h != nil {
		a.db.Exec(`DELETE FROM sessions WHERE hash=?`, h)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *app) handleEnrollCode(w http.ResponseWriter, r *http.Request) {
	code, exp, err := a.newEnrollCode()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"code": code, "expires_at": exp.Unix()})
}

func (a *app) handleListCredentials(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(`SELECT id,name,created_at,last_used_at FROM credentials ORDER BY created_at`)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id []byte
		var name string
		var created, used int64
		if rows.Scan(&id, &name, &created, &used) == nil {
			out = append(out, map[string]any{"id": base64.RawURLEncoding.EncodeToString(id), "name": name, "created_at": created, "last_used_at": used})
		}
	}
	writeJSON(w, 200, out)
}

func (a *app) handleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	id, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "bad id")
		return
	}
	// Keep at least one passkey; recovering from zero needs host access.
	tx, err := a.db.Begin()
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	var n int
	tx.QueryRow(`SELECT COUNT(*) FROM credentials`).Scan(&n)
	if n <= 1 {
		writeErr(w, http.StatusConflict, "can't remove the only passkey")
		return
	}
	res, err := tx.Exec(`DELETE FROM credentials WHERE id=?`, id)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if k, _ := res.RowsAffected(); k == 0 {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if err := tx.Commit(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
