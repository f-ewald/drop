package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func jsonBody(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("bad json %q: %v", rec.Body, err)
	}
}

func uploadOK(t *testing.T, h http.Handler, c *http.Cookie, path, name string, data []byte) fileMeta {
	t.Helper()
	rec := uploadTo(h, c, path, name, data)
	if rec.Code != 201 {
		t.Fatalf("upload %s = %d %s", name, rec.Code, rec.Body)
	}
	var m fileMeta
	jsonBody(t, rec, &m)
	return m
}

func jsonReq(h http.Handler, method, path string, body any, c *http.Cookie) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	return do(h, method, path, b, "application/json", c)
}

func TestTrustedGating(t *testing.T) {
	a, h := testApp(t)
	short, trusted := signIn(t, a), signInTrusted(t, a)
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/enroll-code"}, {"GET", "/api/tokens"}, {"POST", "/api/tokens"},
		{"DELETE", "/api/tokens/x"}, {"DELETE", "/api/credentials/AQ"}, {"POST", "/api/register/begin"},
	} {
		if rec := do(h, tc.method, tc.path, nil, "", short); rec.Code != 403 {
			t.Errorf("short session %s %s = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
	if rec := do(h, "POST", "/api/enroll-code", nil, "", trusted); rec.Code != 200 {
		t.Errorf("trusted enroll-code = %d", rec.Code)
	}
	// A short session can still do the everyday things.
	if rec := do(h, "GET", "/api/files", nil, "", short); rec.Code != 200 {
		t.Errorf("short session list = %d", rec.Code)
	}
	var info struct{ Authenticated, Trusted bool }
	jsonBody(t, do(h, "GET", "/api/session", nil, "", short), &info)
	if !info.Authenticated || info.Trusted {
		t.Errorf("short session info = %+v", info)
	}
}

func TestUploadTokens(t *testing.T) {
	a, h := testApp(t)
	trusted := signInTrusted(t, a)
	var created struct{ ID, Token string }
	jsonBody(t, jsonReq(h, "POST", "/api/tokens", map[string]string{"name": "iPhone"}, trusted), &created)
	if !strings.HasPrefix(created.Token, tokenPrefix) {
		t.Fatalf("token = %q", created.Token)
	}
	bearer := func(method, path, tok string, body []byte, ctype string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+tok)
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	body, ctype := multipartBody("shot.png", png)
	if rec := bearer("POST", "/api/files?folder=Shortcuts", created.Token, body, ctype); rec.Code != 201 {
		t.Fatalf("token upload = %d %s", rec.Code, rec.Body)
	}
	// Upload-only scope: nothing else works with a token.
	for _, tc := range [][2]string{{"GET", "/api/files"}, {"DELETE", "/api/files/" + strings.Repeat("a", 32)}, {"POST", "/api/tokens"}, {"POST", "/api/enroll-code"}} {
		if rec := bearer(tc[0], tc[1], created.Token, nil, ""); rec.Code != 401 {
			t.Errorf("token on %s %s = %d, want 401", tc[0], tc[1], rec.Code)
		}
	}
	if rec := bearer("POST", "/api/files", "drop_"+strings.Repeat("A", 43), body, ctype); rec.Code != 401 {
		t.Errorf("wrong token = %d", rec.Code)
	}
	if rec := bearer("POST", "/api/files", "notprefixed", body, ctype); rec.Code != 401 {
		t.Errorf("unprefixed token = %d", rec.Code)
	}
	var list []map[string]any
	jsonBody(t, do(h, "GET", "/api/tokens", nil, "", trusted), &list)
	if len(list) != 1 || list[0]["last_used_at"].(float64) == 0 || strings.Contains(fmt.Sprint(list[0]), created.Token) {
		t.Errorf("token list = %v", list)
	}
	do(h, "DELETE", "/api/tokens/"+created.ID, nil, "", trusted)
	if rec := bearer("POST", "/api/files", created.Token, body, ctype); rec.Code != 401 {
		t.Errorf("revoked token = %d, want 401", rec.Code)
	}
}

func TestFoldersAndMove(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	m := uploadOK(t, h, c, "/api/files?folder=Trips%2F2026", "a.png", png)
	if m.Folder != "Trips-2026" {
		t.Fatalf("folder = %q", m.Folder)
	}
	rec := jsonReq(h, "PATCH", "/api/files/"+m.ID, map[string]string{"folder": "  Work\x00 "}, c)
	jsonBody(t, rec, &m)
	if m.Folder != "Work" {
		t.Fatalf("moved folder = %q", m.Folder)
	}
	if rec := jsonReq(h, "PATCH", "/api/files/"+m.ID, map[string]string{"folder": ""}, c); !strings.Contains(rec.Body.String(), `"folder":""`) {
		t.Errorf("clear folder = %s", rec.Body)
	}
	rec = jsonReq(h, "PATCH", "/api/files/"+m.ID, map[string]string{"name": " ../Beach.PNG "}, c)
	jsonBody(t, rec, &m)
	if m.Name != "Beach.PNG" {
		t.Fatalf("renamed = %+v", m)
	}
	for _, bad := range []string{"beach.html", "  ", "beach"} {
		if rec := jsonReq(h, "PATCH", "/api/files/"+m.ID, map[string]string{"name": bad}, c); rec.Code != 400 {
			t.Errorf("rename to %q = %d", bad, rec.Code)
		}
	}
	if got := cleanFolder(strings.Repeat("é", 100)); len(got) > 60 {
		t.Errorf("folder not capped: %d bytes", len(got))
	}
}

func TestPublish(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	m := uploadOK(t, h, c, "/api/files", "pic.png", png)
	url := "/p/f/" + m.ID + "/pic.png"
	if rec := do(h, "GET", url, nil, "", nil); rec.Code != 404 {
		t.Fatalf("unpublished public = %d, want 404", rec.Code)
	}
	jsonReq(h, "PATCH", "/api/files/"+m.ID, map[string]bool{"published": true}, c)
	rec := do(h, "GET", url, nil, "", nil) // no cookie
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/png" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("published = %d %v", rec.Code, rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") || strings.Contains(rec.Header().Get("Cache-Control"), "private") {
		t.Errorf("public headers: %v", rec.Header())
	}
	// Published text is still a download, never rendered.
	txt := uploadOK(t, h, c, "/api/files", "n.txt", []byte("hi"))
	jsonReq(h, "PATCH", "/api/files/"+txt.ID, map[string]bool{"published": true}, c)
	if rec := do(h, "GET", "/p/f/"+txt.ID+"/n.txt", nil, "", nil); !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("published txt disposition = %q", rec.Header().Get("Content-Disposition"))
	}
	jsonReq(h, "PATCH", "/api/files/"+m.ID, map[string]bool{"published": false}, c)
	if rec := do(h, "GET", url, nil, "", nil); rec.Code != 404 {
		t.Errorf("after unpublish = %d, want 404", rec.Code)
	}
	if rec := do(h, "GET", "/p/f/"+strings.Repeat("0", 32)+"/x", nil, "", nil); rec.Code != 404 {
		t.Errorf("missing public file = %d", rec.Code)
	}
}

func createShare(t *testing.T, h http.Handler, c *http.Cookie, id string, hours, max int) (token string, rec *httptest.ResponseRecorder) {
	t.Helper()
	rec = jsonReq(h, "POST", "/api/files/"+id+"/shares", map[string]int{"hours": hours, "max_downloads": max}, c)
	var out struct{ Path string }
	json.Unmarshal(rec.Body.Bytes(), &out)
	return strings.TrimPrefix(out.Path, "/s/"), rec
}

func TestShareLimits(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	m := uploadOK(t, h, c, "/api/files", "report.pdf", []byte("%PDF-1.4 hello"))
	for _, bad := range [][2]int{{0, 0}, {-1, 0}, {maxShareHours + 1, 0}, {1, -1}, {1, maxShareDownloads + 1}} {
		if _, rec := createShare(t, h, c, m.ID, bad[0], bad[1]); rec.Code != 400 {
			t.Errorf("share %v = %d, want 400", bad, rec.Code)
		}
	}
	if _, rec := createShare(t, h, c, strings.Repeat("a", 32), 1, 0); rec.Code != 404 {
		t.Errorf("share of missing file = %d", rec.Code)
	}

	token, rec := createShare(t, h, c, m.ID, 24, 2)
	if rec.Code != 201 || token == "" {
		t.Fatalf("create share = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(a.dumpShares(), token) {
		t.Error("plaintext token stored in the database")
	}

	// Opening the link (what a chat previewer does) never uses a download.
	for i := 0; i < 5; i++ {
		land := do(h, "GET", "/s/"+token, nil, "", nil)
		if land.Code != 200 || !strings.Contains(land.Body.String(), "report.pdf") || !strings.Contains(land.Body.String(), "2 downloads left") {
			t.Fatalf("landing = %d %s", land.Code, land.Body)
		}
	}
	if rec := do(h, "GET", "/s/"+token+"/download", nil, "", nil); rec.Code == 200 {
		t.Error("GET download must not serve the file")
	}

	for i := 0; i < 2; i++ {
		dl := do(h, "POST", "/s/"+token+"/download", nil, "", nil) // no cookie
		if dl.Code != 200 || dl.Body.String() != "%PDF-1.4 hello" || !strings.HasPrefix(dl.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("download %d = %d %q", i, dl.Code, dl.Body)
		}
	}
	if dl := do(h, "POST", "/s/"+token+"/download", nil, "", nil); dl.Code != 404 {
		t.Errorf("third download = %d, want 404", dl.Code)
	}
	if land := do(h, "GET", "/s/"+token, nil, "", nil); land.Code != 404 || !strings.Contains(land.Body.String(), "no longer available") {
		t.Errorf("exhausted landing = %d", land.Code)
	}
	var live []shareMeta
	jsonBody(t, do(h, "GET", "/api/shares", nil, "", c), &live)
	if len(live) != 0 {
		t.Errorf("exhausted share still listed: %v", live)
	}
}

func TestShareExpiryRevokeAndFileDelete(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	m := uploadOK(t, h, c, "/api/files", "n.txt", []byte("x"))

	token, _ := createShare(t, h, c, m.ID, 1, 0) // unlimited downloads
	a.db.Exec(`UPDATE shares SET expires_at=?`, time.Now().Add(-time.Second).Unix())
	if rec := do(h, "POST", "/s/"+token+"/download", nil, "", nil); rec.Code != 404 {
		t.Errorf("expired share = %d, want 404", rec.Code)
	}

	token, _ = createShare(t, h, c, m.ID, 1, 0)
	var live []shareMeta
	jsonBody(t, do(h, "GET", "/api/shares", nil, "", c), &live)
	if len(live) != 1 || live[0].FileName != "n.txt" {
		t.Fatalf("live shares = %v", live)
	}
	do(h, "DELETE", "/api/shares/"+live[0].ID, nil, "", c)
	if rec := do(h, "POST", "/s/"+token+"/download", nil, "", nil); rec.Code != 404 {
		t.Errorf("revoked share = %d, want 404", rec.Code)
	}

	token, _ = createShare(t, h, c, m.ID, 1, 0)
	do(h, "DELETE", "/api/files/"+m.ID, nil, "", c)
	if rec := do(h, "POST", "/s/"+token+"/download", nil, "", nil); rec.Code != 404 {
		t.Errorf("share of deleted file = %d, want 404", rec.Code)
	}
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM shares`).Scan(&n)
	if n != 0 {
		t.Errorf("%d shares survived file deletion", n)
	}
}

// Ten simultaneous downloads of a one-download link: exactly one may win.
func TestShareLimitIsAtomic(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	m := uploadOK(t, h, c, "/api/files", "n.txt", []byte("x"))
	token, _ := createShare(t, h, c, m.ID, 1, 1)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if do(h, "POST", "/s/"+token+"/download", nil, "", nil).Code == 200 {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent downloads succeeded, want exactly 1", ok)
	}
}

func TestMetricsDoNotLeakTokens(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	m := uploadOK(t, h, c, "/api/files", "n.txt", []byte("x"))
	token, _ := createShare(t, h, c, m.ID, 1, 0)
	do(h, "GET", "/s/"+token, nil, "", nil)
	do(h, "POST", "/s/"+token+"/download", nil, "", nil)

	mfs, err := a.metrics.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, mf := range mfs {
		names[mf.GetName()] = true
		for _, mm := range mf.GetMetric() {
			for _, l := range mm.GetLabel() {
				if strings.Contains(l.GetValue(), token) || strings.Contains(l.GetValue(), m.ID) {
					t.Errorf("secret in label %s=%q", l.GetName(), l.GetValue())
				}
			}
		}
	}
	for _, want := range []string{"http_requests_total", "drop_files", "drop_stored_bytes", "drop_active_shares", "drop_downloads_total", "go_goroutines", "process_cpu_seconds_total"} {
		if !names[want] {
			t.Errorf("metric %s missing", want)
		}
	}
}

// A database created before folders/publishing existed must open and keep its files.
func TestMigrationFromV1(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+dir+"/drop.db")
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(`CREATE TABLE files (id TEXT PRIMARY KEY, name TEXT NOT NULL, size INTEGER NOT NULL,
		content_type TEXT NOT NULL, inline INTEGER NOT NULL, uploaded_at INTEGER NOT NULL)`)
	db.Exec(`INSERT INTO files VALUES('` + strings.Repeat("a", 32) + `','old.txt',3,'text/plain',0,1)`)
	db.Close()

	for i := 0; i < 2; i++ { // twice: re-running migrations must be a no-op
		db, err = openDB(dir + "/drop.db")
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		var name, folder string
		var published bool
		if err := db.QueryRow(`SELECT name,folder,published FROM files`).Scan(&name, &folder, &published); err != nil || name != "old.txt" || folder != "" || published {
			t.Fatalf("migrated row: %v %q %q %v", err, name, folder, published)
		}
		db.Close()
	}
}

func (a *app) dumpShares() string {
	rows, _ := a.db.Query(`SELECT id, hex(token_hash), file_id FROM shares`)
	defer rows.Close()
	var sb strings.Builder
	for rows.Next() {
		var x, y, z string
		rows.Scan(&x, &y, &z)
		sb.WriteString(x + y + z)
	}
	return sb.String()
}

// ---- upload links ----

func createUploadLink(t *testing.T, h http.Handler, c *http.Cookie, body map[string]any) (token string, rec *httptest.ResponseRecorder) {
	t.Helper()
	rec = jsonReq(h, "POST", "/api/upload-links", body, c)
	var out struct{ Path string }
	json.Unmarshal(rec.Body.Bytes(), &out)
	return strings.TrimPrefix(out.Path, "/u/"), rec
}

func TestUploadLinkSingleUse(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	for _, bad := range []map[string]any{{"hours": 0}, {"hours": maxShareHours + 1}, {"hours": 1, "max_mb": 99}, {"hours": 1, "max_mb": -1}} {
		if _, rec := createUploadLink(t, h, c, bad); rec.Code != 400 {
			t.Errorf("link %v = %d, want 400", bad, rec.Code)
		}
	}
	token, rec := createUploadLink(t, h, c, map[string]any{"hours": 24, "note": "Photos for <b>Anna</b>"})
	if rec.Code != 201 || token == "" {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(a.dumpTable("upload_links"), token) {
		t.Error("plaintext upload token stored")
	}

	page := do(h, "GET", "/u/"+token, nil, "", nil)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Photos for &lt;b&gt;Anna&lt;/b&gt;") || strings.Contains(page.Body.String(), "<b>Anna") {
		t.Fatalf("page = %d %s", page.Code, page.Body)
	}
	if page.Header().Get("Referrer-Policy") != "same-origin" {
		t.Errorf("form page referrer policy = %q (no-referrer makes browsers send Origin: null)", page.Header().Get("Referrer-Policy"))
	}

	// No cookie at all: the link is the credential.
	up := uploadTo(h, nil, "/u/"+token, "hello.txt", []byte("from a stranger"))
	if up.Code != 200 || !strings.Contains(up.Body.String(), "file received") || !strings.Contains(up.Body.String(), "hello.txt") {
		t.Fatalf("upload via link = %d %s", up.Code, up.Body)
	}
	var files struct{ Files []fileMeta }
	jsonBody(t, do(h, "GET", "/api/files", nil, "", c), &files)
	if len(files.Files) != 1 || files.Files[0].Folder != "Inbox" || files.Files[0].Published {
		t.Fatalf("received file = %+v", files.Files)
	}

	// Single use: the link is dead now.
	if again := uploadTo(h, nil, "/u/"+token, "two.txt", []byte("again")); again.Code != 404 {
		t.Errorf("second upload = %d, want 404", again.Code)
	}
	if page := do(h, "GET", "/u/"+token, nil, "", nil); page.Code != 404 {
		t.Errorf("page after use = %d, want 404", page.Code)
	}
	var links []uploadLink
	jsonBody(t, do(h, "GET", "/api/upload-links", nil, "", c), &links)
	if len(links) != 1 || links[0].State != "received" || links[0].FileName != "hello.txt" {
		t.Errorf("link list = %+v", links)
	}
}

func TestUploadLinkRejectionDoesNotBurnIt(t *testing.T) {
	a, h := testApp(t)
	a.cfg.maxFile = 3 << 20
	c := signIn(t, a)
	token, _ := createUploadLink(t, h, c, map[string]any{"hours": 1, "max_mb": 1, "folder": "Anna"})

	if r := uploadTo(h, nil, "/u/"+token, "evil.html", []byte("<script>1</script>")); r.Code != 415 || !strings.Contains(r.Body.String(), "not allowed") {
		t.Errorf("html upload = %d", r.Code)
	}
	big := append([]byte("PK\x03\x04"), make([]byte, 1536<<10)...)
	if r := uploadTo(h, nil, "/u/"+token, "big.zip", big); r.Code != 413 {
		t.Errorf("over the link's own cap = %d, want 413", r.Code)
	}
	// Still usable, and lands in the folder the owner chose.
	if r := uploadTo(h, nil, "/u/"+token, "ok.txt", []byte("fine")); r.Code != 200 {
		t.Fatalf("upload after rejections = %d %s", r.Code, r.Body)
	}
	var files struct{ Files []fileMeta }
	jsonBody(t, do(h, "GET", "/api/files", nil, "", c), &files)
	if len(files.Files) != 1 || files.Files[0].Folder != "Anna" {
		t.Errorf("files = %+v", files.Files)
	}
}

func TestUploadLinkConcurrentSubmissions(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	token, _ := createUploadLink(t, h, c, map[string]any{"hours": 1})
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if uploadTo(h, nil, "/u/"+token, fmt.Sprintf("f%d.txt", i), []byte("x")).Code == 200 {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM files`).Scan(&n)
	if ok != 1 || n != 1 {
		t.Fatalf("%d submissions succeeded and %d files stored, want exactly 1 and 1", ok, n)
	}
}

func TestUploadLinkExpiryRevokeAndStaleClaim(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)

	token, _ := createUploadLink(t, h, c, map[string]any{"hours": 1})
	a.db.Exec(`UPDATE upload_links SET expires_at=?`, time.Now().Add(-time.Second).Unix())
	if r := uploadTo(h, nil, "/u/"+token, "a.txt", []byte("x")); r.Code != 404 {
		t.Errorf("expired = %d", r.Code)
	}

	token, _ = createUploadLink(t, h, c, map[string]any{"hours": 1})
	var links []uploadLink
	jsonBody(t, do(h, "GET", "/api/upload-links", nil, "", c), &links)
	do(h, "DELETE", "/api/upload-links/"+links[0].ID, nil, "", c)
	if r := uploadTo(h, nil, "/u/"+token, "a.txt", []byte("x")); r.Code != 404 {
		t.Errorf("revoked = %d", r.Code)
	}

	// A fresh in-flight claim blocks others; an abandoned one (older than the timeout) doesn't.
	token, _ = createUploadLink(t, h, c, map[string]any{"hours": 1})
	a.db.Exec(`UPDATE upload_links SET state=1, claimed_at=?`, time.Now().Unix())
	if r := uploadTo(h, nil, "/u/"+token, "a.txt", []byte("x")); r.Code != 409 {
		t.Errorf("busy link = %d, want 409", r.Code)
	}
	a.db.Exec(`UPDATE upload_links SET claimed_at=?`, time.Now().Add(-time.Hour).Unix())
	if r := uploadTo(h, nil, "/u/"+token, "a.txt", []byte("x")); r.Code != 200 {
		t.Errorf("abandoned claim = %d, want 200", r.Code)
	}
}

func TestUploadLinkNeedsSameOrigin(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	token, _ := createUploadLink(t, h, c, map[string]any{"hours": 1})
	body, ctype := multipartBody("a.txt", []byte("x"))
	for _, origin := range []string{"null", "https://evil.example"} {
		req := httptest.NewRequest("POST", "/u/"+token, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", ctype)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Errorf("Origin %q = %d, want 403", origin, rec.Code)
		}
	}
}

func (a *app) dumpTable(name string) string {
	rows, _ := a.db.Query(`SELECT * FROM ` + name)
	defer rows.Close()
	cols, _ := rows.Columns()
	var sb strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		rows.Scan(ptrs...)
		sb.WriteString(fmt.Sprint(vals...))
	}
	return sb.String()
}
