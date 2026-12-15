package main

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type metrics struct {
	reg           *prometheus.Registry
	requests      *prometheus.CounterVec
	duration      *prometheus.HistogramVec
	uploads       *prometheus.CounterVec
	uploadBytes   prometheus.Counter
	downloads     *prometheus.CounterVec
	logins        *prometheus.CounterVec
	sharesCreated prometheus.Counter
	linksCreated  prometheus.Counter
	enrollments   prometheus.Counter
}

func newMetrics(a *app) *metrics {
	m := &metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "http_requests_total", Help: "HTTP requests by route pattern, method and status."}, []string{"route", "method", "status_code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "http_request_duration_seconds", Help: "HTTP request duration by route pattern.",
			Buckets: []float64{.005, .025, .1, .5, 1, 5, 30, 120}}, []string{"route", "method"}),
		uploads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "drop_uploads_total", Help: "Upload attempts by source (api, link) and result."}, []string{"source", "result"}),
		uploadBytes: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "drop_upload_bytes_total", Help: "Bytes stored by successful uploads."}),
		downloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "drop_downloads_total", Help: "File downloads by kind (private, public, share)."}, []string{"kind"}),
		logins: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "drop_logins_total", Help: "Passkey sign-in attempts by result."}, []string{"result"}),
		sharesCreated: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "drop_shares_created_total", Help: "Share links created."}),
		linksCreated: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "drop_upload_links_created_total", Help: "Upload links created."}),
		enrollments: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "drop_passkeys_registered_total", Help: "Passkeys registered."}),
	}
	m.reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.requests, m.duration, m.uploads, m.uploadBytes, m.downloads, m.logins, m.sharesCreated, m.linksCreated, m.enrollments)
	// Pre-create the label values dashboards graph, so rate() has a series from the first scrape.
	for _, src := range []string{"api", "link"} {
		for _, r := range []string{"ok", "rejected_type", "too_large", "quota", "bad_request", "error"} {
			m.uploads.WithLabelValues(src, r)
		}
	}
	for _, k := range []string{"private", "public", "share"} {
		m.downloads.WithLabelValues(k)
	}
	for _, r := range []string{"ok", "failed"} {
		m.logins.WithLabelValues(r)
	}

	// Gauges read the database at scrape time, so they can't drift from the truth.
	count := func(name, help, query string, args ...any) {
		m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, func() float64 {
			var n float64
			a.db.QueryRow(query, args...).Scan(&n)
			return n
		}))
	}
	count("drop_files", "Stored files.", `SELECT COUNT(*) FROM files`)
	count("drop_files_published", "Files published at /p/f/.", `SELECT COUNT(*) FROM files WHERE published=1`)
	count("drop_stored_bytes", "Total size of stored files.", `SELECT COALESCE(SUM(size),0) FROM files`)
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "drop_quota_bytes", Help: "Configured storage quota."},
		func() float64 { return float64(a.cfg.quota) }))
	count("drop_passkeys", "Registered passkeys.", `SELECT COUNT(*) FROM credentials`)
	count("drop_upload_tokens", "Upload tokens.", `SELECT COUNT(*) FROM tokens`)
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "drop_upload_links_active", Help: "Upload links still waiting for a file."},
		func() float64 {
			var n float64
			a.db.QueryRow(`SELECT COUNT(*) FROM upload_links WHERE state<2 AND expires_at>?`, time.Now().Unix()).Scan(&n)
			return n
		}))
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "drop_active_sessions", Help: "Unexpired sessions."},
		func() float64 {
			var n float64
			a.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE expires_at>?`, time.Now().Unix()).Scan(&n)
			return n
		}))
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "drop_active_shares", Help: "Share links still usable."},
		func() float64 {
			var n float64
			a.db.QueryRow(`SELECT COUNT(*) FROM shares s WHERE `+liveShare, time.Now().Unix()).Scan(&n)
			return n
		}))
	return m
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int)           { w.code = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// instrument records every request by route *pattern* (never the raw path, which
// would put file ids and share tokens into label values).
func (a *app) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, code: 200}
		start := time.Now()
		next.ServeHTTP(sw, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		a.metrics.requests.WithLabelValues(route, r.Method, strconv.Itoa(sw.code)).Inc()
		a.metrics.duration.WithLabelValues(route, r.Method).Observe(time.Since(start).Seconds())
	})
}

// serveMetrics exposes /metrics on its own port, which is never routed through Traefik.
func (a *app) serveMetrics(addr string) {
	if addr == "" {
		return
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(a.metrics.reg, promhttp.HandlerOpts{}))
	go func() {
		if err := http.ListenAndServe(addr, mux); err != nil {
			slog.Error("metrics server", "err", err)
		}
	}()
}
