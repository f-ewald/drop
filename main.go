// Command drop is a small private file drop: a public static site plus
// passkey-protected uploads. See README.md.
package main

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

//go:embed all:web/dist
var distFS embed.FS

type config struct {
	addr, metricsAddr, dataDir, publicDir, origin, rpID string
	maxFile, quota                                      int64
	sessionTTL, rememberTTL                             time.Duration
}

type app struct {
	cfg        config
	db         *sql.DB
	wa         *webauthn.WebAuthn
	ceremonies ceremonyStore
	perIP      *limiter
	global     *limiter
	shareLimit *limiter
	metrics    *metrics
	filesMu    sync.Mutex
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int64) int64 {
	if v, err := strconv.ParseInt(os.Getenv(key), 10, 64); err == nil && v > 0 {
		return v
	}
	return def
}

func loadConfig() (config, error) {
	c := config{
		addr:        env("DROP_ADDR", ":8080"),
		metricsAddr: env("DROP_METRICS_ADDR", ":9464"),
		dataDir:     env("DROP_DATA", "/data"),
		publicDir:   env("DROP_PUBLIC_DIR", "/public"),
		origin:      strings.TrimRight(env("DROP_ORIGIN", "https://drop.fewald.net"), "/"),
		maxFile:     envInt("DROP_MAX_FILE_BYTES", 100<<20), // Cloudflare's request body limit on Free/Pro
		quota:       envInt("DROP_QUOTA_BYTES", 10<<30),
		sessionTTL:  time.Duration(envInt("DROP_SESSION_MINUTES", 60)) * time.Minute,
		rememberTTL: time.Duration(envInt("DROP_REMEMBER_DAYS", 30)) * 24 * time.Hour,
	}
	u, err := url.Parse(c.origin)
	if err != nil || u.Host == "" {
		return c, fmt.Errorf("DROP_ORIGIN %q is not a URL", c.origin)
	}
	c.rpID = env("DROP_RP_ID", u.Hostname())
	return c, nil
}

func newApp(cfg config) (*app, error) {
	for _, d := range []string{cfg.dataDir, filepath.Join(cfg.dataDir, "files"), filepath.Join(cfg.dataDir, "tmp")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, err
		}
	}
	db, err := openDB(filepath.Join(cfg.dataDir, "drop.db"))
	if err != nil {
		return nil, err
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL}
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: "Drop", RPID: cfg.rpID, RPOrigins: []string{cfg.origin},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return nil, err
	}
	a := &app{cfg: cfg, db: db, wa: wa, perIP: newLimiter(20, time.Minute), global: newLimiter(120, time.Minute),
		shareLimit: newLimiter(60, time.Minute)}
	a.metrics = newMetrics(a)
	return a, nil
}

const csp = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; " +
	"frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"

// secure adds hardening headers and blocks cross-site state changes. SameSite=Strict
// on the cookie is the first line; the Origin check is the second.
func (a *app) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		if !strings.HasPrefix(r.URL.Path, "/p/") { // /p/ is your own public static site: no app CSP
			h.Set("Content-Security-Policy", csp)
			h.Set("X-Frame-Options", "DENY")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if o := r.Header.Get("Origin"); (o != "" && o != a.cfg.origin) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				writeErr(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// noListFS serves files but never a directory listing.
type noListFS struct{ http.FileSystem }

func (n noListFS) Open(name string) (http.File, error) {
	f, err := n.FileSystem.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || st.IsDir() {
		idx, ierr := n.FileSystem.Open(path.Join(name, "index.html"))
		if ierr != nil {
			f.Close()
			return nil, os.ErrNotExist
		}
		idx.Close()
	}
	return f, nil
}

func (a *app) routes() (http.Handler, error) {
	dist, err := fs.Sub(distFS, "web/dist")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })

	mux.HandleFunc("GET /api/session", a.handleSession)
	mux.HandleFunc("POST /api/register/begin", a.throttle(a.handleRegisterBegin))
	mux.HandleFunc("POST /api/register/finish", a.throttle(a.handleRegisterFinish))
	mux.HandleFunc("POST /api/login/begin", a.throttle(a.handleLoginBegin))
	mux.HandleFunc("POST /api/login/finish", a.throttle(a.handleLoginFinish))
	mux.HandleFunc("POST /api/logout", a.handleLogout)

	mux.HandleFunc("POST /api/enroll-code", a.requireTrusted(a.handleEnrollCode))
	mux.HandleFunc("GET /api/credentials", a.require(a.handleListCredentials))
	mux.HandleFunc("DELETE /api/credentials/{id}", a.requireTrusted(a.handleDeleteCredential))

	mux.HandleFunc("GET /api/tokens", a.requireTrusted(a.handleListTokens))
	mux.HandleFunc("POST /api/tokens", a.requireTrusted(a.handleCreateToken))
	mux.HandleFunc("DELETE /api/tokens/{id}", a.requireTrusted(a.handleDeleteToken))

	mux.HandleFunc("GET /api/files", a.require(a.handleListFiles))
	mux.HandleFunc("POST /api/files", a.requireUploader(a.handleUpload)) // session or upload token
	mux.HandleFunc("GET /api/files/{id}", a.require(a.handleDownload))
	mux.HandleFunc("GET /api/files/{id}/thumb", a.require(a.handleThumb))
	mux.HandleFunc("PATCH /api/files/{id}", a.require(a.handlePatchFile))
	mux.HandleFunc("DELETE /api/files/{id}", a.require(a.handleDeleteFile))

	mux.HandleFunc("POST /api/files/{id}/shares", a.require(a.handleCreateShare))
	mux.HandleFunc("GET /api/shares", a.require(a.handleListShares))
	mux.HandleFunc("DELETE /api/shares/{id}", a.require(a.handleRevokeShare))

	mux.HandleFunc("POST /api/upload-links", a.require(a.handleCreateUploadLink))
	mux.HandleFunc("GET /api/upload-links", a.require(a.handleListUploadLinks))
	mux.HandleFunc("DELETE /api/upload-links/{id}", a.require(a.handleRevokeUploadLink))

	// Public, no session: share links, upload links and published files. All unguessable URLs.
	mux.HandleFunc("GET /u/{token}", a.limitShares(a.handleUploadPage))
	mux.HandleFunc("POST /u/{token}", a.limitShares(a.handleUploadSubmit))
	mux.HandleFunc("GET /s/{token}", a.limitShares(a.handleShareLanding))
	mux.HandleFunc("POST /s/{token}/download", a.limitShares(a.handleShareDownload))
	mux.HandleFunc("GET /p/f/{id}/{name}", a.limitShares(a.handlePublic))

	// Public static files: whatever the host puts in DROP_PUBLIC_DIR, read-only.
	mux.Handle("/p/", http.StripPrefix("/p/", http.FileServer(noListFS{http.Dir(a.cfg.publicDir)})))

	assets := http.FileServerFS(dist)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		assets.ServeHTTP(w, r)
	})
	return a.instrument(a.secure(mux)), nil
}

// limitShares keeps token-guessing and hammering of the public endpoints cheap to refuse.
func (a *app) limitShares(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.shareLimit.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		h(w, r)
	}
}

func (a *app) janitor(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.cleanup()
			a.ceremonies.sweep()
			a.perIP.sweep()
			a.global.sweep()
			a.shareLimit.sweep()
			// Leftovers from an upload that died mid-copy.
			if ents, err := os.ReadDir(a.tmpDir()); err == nil {
				for _, e := range ents {
					if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
						os.Remove(filepath.Join(a.tmpDir(), e.Name()))
					}
				}
			}
		}
	}
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil)))
	cfg, err := loadConfig()
	if err != nil {
		slog.Error("config", "err", err)
		os.Exit(1)
	}
	a, err := newApp(cfg)
	if err != nil {
		slog.Error("startup", "err", err)
		os.Exit(1)
	}

	if len(os.Args) > 1 && os.Args[1] == "enroll" {
		code, exp, err := a.newEnrollCode()
		if err != nil {
			slog.Error("enroll", "err", err)
			os.Exit(1)
		}
		fmt.Printf("Enrollment code: %s\nValid until %s, usable once.\nOpen %s and choose \"Enroll this device\".\n",
			code, exp.Format("15:04 MST"), cfg.origin)
		return
	}

	h, err := a.routes()
	if err != nil {
		slog.Error("routes", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go a.janitor(ctx)
	a.serveMetrics(cfg.metricsAddr)

	srv := &http.Server{
		Addr: cfg.addr, Handler: h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// No overall ReadTimeout: large uploads on slow links must be able to finish.
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	slog.Info("listening", "addr", cfg.addr, "origin", cfg.origin, "rp_id", cfg.rpID)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		slog.Error("server", "err", err)
		os.Exit(1)
	}
}
