package main

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const testOrigin = "https://drop.example.test"

func testApp(t *testing.T) (*app, http.Handler) {
	t.Helper()
	t.Setenv("DROP_DATA", t.TempDir())
	t.Setenv("DROP_PUBLIC_DIR", t.TempDir())
	t.Setenv("DROP_ORIGIN", testOrigin)
	t.Setenv("DROP_MAX_FILE_BYTES", "1048576")
	t.Setenv("DROP_QUOTA_BYTES", "2097152")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h, err := a.routes()
	if err != nil {
		t.Fatal(err)
	}
	return a, h
}

// signIn mints a short, non-remembered session directly, bypassing WebAuthn (covered by the browser e2e).
func signIn(t *testing.T, a *app) *http.Cookie { return mint(t, a, false) }

// signInTrusted is a "Remember this device" session.
func signInTrusted(t *testing.T, a *app) *http.Cookie { return mint(t, a, true) }

func mint(t *testing.T, a *app, remember bool) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := a.newSession(rec, remember); err != nil {
		t.Fatal(err)
	}
	return rec.Result().Cookies()[0]
}

func do(h http.Handler, method, path string, body []byte, ctype string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", testOrigin)
	}
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func multipartBody(name string, data []byte) ([]byte, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", name)
	fw.Write(data)
	mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

func uploadTo(h http.Handler, c *http.Cookie, path, name string, data []byte) *httptest.ResponseRecorder {
	body, ctype := multipartBody(name, data)
	return do(h, "POST", path, body, ctype, c)
}

func upload(h http.Handler, c *http.Cookie, name string, data []byte) *httptest.ResponseRecorder {
	return uploadTo(h, c, "/api/files", name, data)
}

var png = append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...)

func TestPrivateEndpointsNeedSession(t *testing.T) {
	_, h := testApp(t)
	for _, tc := range [][2]string{
		{"GET", "/api/files"}, {"POST", "/api/files"}, {"GET", "/api/files/" + strings.Repeat("a", 32)},
		{"DELETE", "/api/files/" + strings.Repeat("a", 32)}, {"POST", "/api/enroll-code"},
		{"GET", "/api/credentials"}, {"DELETE", "/api/credentials/abc"},
		{"PATCH", "/api/files/" + strings.Repeat("a", 32)}, {"POST", "/api/files/" + strings.Repeat("a", 32) + "/shares"},
		{"GET", "/api/shares"}, {"DELETE", "/api/shares/x"}, {"GET", "/api/tokens"}, {"POST", "/api/tokens"}, {"DELETE", "/api/tokens/x"},
	} {
		if rec := do(h, tc[0], tc[1], nil, "", nil); rec.Code != 401 {
			t.Errorf("%s %s without session = %d, want 401", tc[0], tc[1], rec.Code)
		}
	}
}

func TestSessionExpiryAndLogout(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	if rec := do(h, "GET", "/api/files", nil, "", c); rec.Code != 200 {
		t.Fatalf("fresh session = %d", rec.Code)
	}
	a.db.Exec(`UPDATE sessions SET expires_at=?`, time.Now().Add(-time.Second).Unix())
	if rec := do(h, "GET", "/api/files", nil, "", c); rec.Code != 401 {
		t.Fatalf("expired session = %d, want 401", rec.Code)
	}
	c = signIn(t, a)
	do(h, "POST", "/api/logout", nil, "", c)
	if rec := do(h, "GET", "/api/files", nil, "", c); rec.Code != 401 {
		t.Fatalf("session after logout = %d, want 401", rec.Code)
	}
}

func TestForgedCookieRejected(t *testing.T) {
	_, h := testApp(t)
	forged := &http.Cookie{Name: cookieName, Value: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
	if rec := do(h, "GET", "/api/files", nil, "", forged); rec.Code != 401 {
		t.Fatalf("forged cookie = %d, want 401", rec.Code)
	}
}

func TestCrossOriginWriteRefused(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	req := httptest.NewRequest("POST", "/api/logout", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
	}
}

func TestEnrollCodeSingleUseAndExpiry(t *testing.T) {
	a, _ := testApp(t)
	code, _, err := a.newEnrollCode()
	if err != nil {
		t.Fatal(err)
	}
	// Typing it lowercase, without the dash, or with spaces must still match.
	h := normalizeCode(strings.ToLower(strings.ReplaceAll(code, "-", " ")))
	if !a.codeValid(h) {
		t.Fatal("code should be valid")
	}
	if !a.consumeCode(h) {
		t.Fatal("first consume should win")
	}
	if a.consumeCode(h) || a.codeValid(h) {
		t.Fatal("code must be single use")
	}
	code, _, _ = a.newEnrollCode()
	a.db.Exec(`UPDATE enroll_codes SET expires_at=?`, time.Now().Add(-time.Minute).Unix())
	if a.codeValid(normalizeCode(code)) || a.consumeCode(normalizeCode(code)) {
		t.Fatal("expired code must not work")
	}
}

func TestRegisterBeginNeedsValidCode(t *testing.T) {
	_, h := testApp(t)
	rec := do(h, "POST", "/api/register/begin", []byte(`{"code":"AAAAA-AAAAA"}`), "application/json", nil)
	if rec.Code != 403 {
		t.Fatalf("bad code = %d, want 403", rec.Code)
	}
	rec = do(h, "POST", "/api/register/finish?id=nope", nil, "", nil)
	if rec.Code != 400 {
		t.Fatalf("unknown ceremony = %d, want 400", rec.Code)
	}
}

func TestRegisterBeginWithCodeAndCeremonySingleUse(t *testing.T) {
	a, h := testApp(t)
	code, _, _ := a.newEnrollCode()
	rec := do(h, "POST", "/api/register/begin", []byte(`{"code":"`+code+`"}`), "application/json", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"residentKey":"required"`) {
		t.Fatalf("begin = %d %s", rec.Code, rec.Body)
	}
	// Starting a ceremony must not burn the code; only a verified finish does.
	if !a.codeValid(normalizeCode(code)) {
		t.Fatal("begin consumed the code")
	}
}

func TestUploadRoundTrip(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	rec := upload(h, c, "../../etc/pic.PNG", png)
	if rec.Code != 201 {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"name":"pic.PNG"`) {
		t.Fatalf("path not stripped from name: %s", rec.Body)
	}
	id := strings.Split(strings.Split(rec.Body.String(), `"id":"`)[1], `"`)[0]

	dl := do(h, "GET", "/api/files/"+id, nil, "", c)
	if dl.Code != 200 || !bytes.Equal(dl.Body.Bytes(), png) {
		t.Fatalf("download = %d", dl.Code)
	}
	if got := dl.Header().Get("Content-Type"); got != "image/png" {
		t.Errorf("png content type = %q", got)
	}
	if dl.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(dl.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Error("download missing nosniff/sandbox headers")
	}
	if forced := do(h, "GET", "/api/files/"+id+"?download=1", nil, "", c); !strings.HasPrefix(forced.Header().Get("Content-Disposition"), "attachment") {
		t.Error("?download=1 should force attachment")
	}

	if rec := do(h, "DELETE", "/api/files/"+id, nil, "", c); rec.Code != 200 {
		t.Fatalf("delete = %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/files/"+id, nil, "", c); rec.Code != 404 {
		t.Fatalf("download after delete = %d, want 404", rec.Code)
	}
}

func TestUploadRejections(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	cases := []struct {
		name string
		data []byte
		want int
	}{
		{"x.html", []byte("<html><script>alert(1)</script>"), 415},
		{"x.svg", []byte("<svg onload=alert(1)>"), 415},
		{"noext", []byte("hi"), 415},
		{"evil.png", []byte("<html><script>alert(1)</script></html>"), 415}, // extension lies
		{"big.zip", append([]byte("PK\x03\x04"), make([]byte, 1<<20)...), 413},
	}
	for _, tc := range cases {
		if rec := upload(h, c, tc.name, tc.data); rec.Code != tc.want {
			t.Errorf("%s = %d, want %d (%s)", tc.name, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestNonImageNeverInline(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	rec := upload(h, c, "notes.txt", []byte("hello"))
	if rec.Code != 201 {
		t.Fatalf("txt upload = %d %s", rec.Code, rec.Body)
	}
	id := strings.Split(strings.Split(rec.Body.String(), `"id":"`)[1], `"`)[0]
	dl := do(h, "GET", "/api/files/"+id, nil, "", c)
	if !strings.HasPrefix(dl.Header().Get("Content-Disposition"), "attachment") || dl.Header().Get("Content-Type") != "application/octet-stream" {
		t.Errorf("text served as %q / %q", dl.Header().Get("Content-Type"), dl.Header().Get("Content-Disposition"))
	}
}

func TestQuota(t *testing.T) {
	a, h := testApp(t) // quota 2 MiB, max file 1 MiB
	c := signIn(t, a)
	chunk := append([]byte("PK\x03\x04"), make([]byte, 900<<10)...)
	for i, want := range []int{201, 201, 507} {
		if rec := upload(h, c, "a.zip", chunk); rec.Code != want {
			t.Fatalf("upload %d = %d, want %d (%s)", i, rec.Code, want, rec.Body)
		}
	}
}

func TestDownloadRejectsBadIDs(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	for _, id := range []string{"..%2f..%2fetc%2fpasswd", "ABC", strings.Repeat("g", 32)} {
		if rec := do(h, "GET", "/api/files/"+id, nil, "", c); rec.Code != 404 {
			t.Errorf("id %q = %d, want 404", id, rec.Code)
		}
	}
}

func TestPublicDirNoListing(t *testing.T) {
	a, h := testApp(t)
	if rec := do(h, "GET", "/p/", nil, "", nil); rec.Code != 404 {
		t.Errorf("listing = %d, want 404", rec.Code)
	}
	if err := writeFile(a.cfg.publicDir+"/hello.txt", "hi"); err != nil {
		t.Fatal(err)
	}
	if rec := do(h, "GET", "/p/hello.txt", nil, "", nil); rec.Code != 200 || rec.Body.String() != "hi" {
		t.Errorf("public file = %d %q", rec.Code, rec.Body)
	}
	if rec := do(h, "GET", "/p/../drop.db", nil, "", nil); rec.Code == 200 {
		t.Error("escaped the public dir")
	}
}

func TestCannotDeleteLastCredential(t *testing.T) {
	a, h := testApp(t)
	c := signInTrusted(t, a)
	a.db.Exec(`INSERT INTO credentials(id,name,data,created_at) VALUES(x'01','a','{}',1)`)
	rec := do(h, "DELETE", "/api/credentials/"+base64.RawURLEncoding.EncodeToString([]byte{1}), nil, "", c)
	if rec.Code != 409 {
		t.Fatalf("delete last credential = %d, want 409", rec.Code)
	}
	a.db.Exec(`INSERT INTO credentials(id,name,data,created_at) VALUES(x'02','b','{}',2)`)
	rec = do(h, "DELETE", "/api/credentials/"+base64.RawURLEncoding.EncodeToString([]byte{1}), nil, "", c)
	if rec.Code != 200 {
		t.Fatalf("delete with spare = %d, want 200", rec.Code)
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !l.allow("k") {
			t.Fatal("under limit blocked")
		}
	}
	if l.allow("k") || !l.allow("other") {
		t.Fatal("limit should be per key")
	}
}

func TestCleanName(t *testing.T) {
	for in, want := range map[string]string{
		"a/b/c.png": "c.png", `..\..\x.pdf`: "x.pdf", "": "file", "..": "file", "ok\x00\n.txt": "ok.txt",
	} {
		if got := cleanName(in); got != want {
			t.Errorf("cleanName(%q) = %q, want %q", in, got, want)
		}
	}
}

func writeFile(path, s string) error { return os.WriteFile(path, []byte(s), 0o644) }
