package serve

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

const testPort = 43210

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// fixture: a server on testPort (not listening: requests go to its
// handler), its launch token, its log and its clock.
type fixture struct {
	s     *Server
	token string
	logs  *bytes.Buffer
	clock *clock
	t     *testing.T
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	logs := &bytes.Buffer{}
	c := &clock{t: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}
	s, err := newServer(testPort, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), c.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.sessions.newLaunch()
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{s: s, token: tok, logs: logs, clock: c, t: t}
}

// do sends a request as the page would (this server's Host, and for a POST
// its Origin and a JSON body); edit changes it first.
func (f *fixture) do(method, path, body string, edit func(r *http.Request)) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, "http://127.0.0.1:43210"+path, strings.NewReader(body))
	r.Host = "127.0.0.1:43210"
	if method == http.MethodPost {
		r.Header.Set("Origin", "http://127.0.0.1:43210")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	f.s.handler.ServeHTTP(w, r)
	return w
}

// login exchanges the launch token: the session cookie and header secret.
func (f *fixture) login() (cookie *http.Cookie, header string) {
	f.t.Helper()
	w := f.do(http.MethodPost, "/api/v1/session", `{"token":"`+f.token+`"}`, nil)
	if w.Code != http.StatusOK {
		f.t.Fatalf("exchange: %d %s", w.Code, w.Body)
	}
	var body struct{ Session string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Session == "" {
		f.t.Fatalf("exchange body: %s", w.Body)
	}
	cs := w.Result().Cookies()
	if len(cs) != 1 {
		f.t.Fatalf("cookies: %v", cs)
	}
	return cs[0], body.Session
}

func (f *fixture) status(c *http.Cookie, header string) *httptest.ResponseRecorder {
	return f.do(http.MethodGet, "/api/v1/status", "", func(r *http.Request) {
		if c != nil {
			r.AddCookie(c)
		}
		if header != "" {
			r.Header.Set(sessionHeader, header)
		}
	})
}

func TestWrongHostIsRefused(t *testing.T) {
	f := newFixture(t)
	for _, host := range []string{"evil.example:43210", "127.0.0.1:43211", "localhost", "127.0.0.1", "[::1]:43210", "attacker.127.0.0.1.nip.io:43210"} {
		w := f.do(http.MethodGet, "/", "", func(r *http.Request) { r.Host = host })
		if w.Code != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: %d, want 421", host, w.Code)
		}
	}
	for _, host := range []string{"127.0.0.1:43210", "localhost:43210"} {
		if w := f.do(http.MethodGet, "/", "", func(r *http.Request) { r.Host = host }); w.Code != http.StatusOK {
			t.Errorf("Host %q: %d, want 200", host, w.Code)
		}
	}
}

func TestWrongOriginIsRefused(t *testing.T) {
	f := newFixture(t)
	body := `{"token":"` + f.token + `"}`
	for name, edit := range map[string]func(r *http.Request){
		"another origin":      func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") },
		"another port":        func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:8080") },
		"https":               func(r *http.Request) { r.Header.Set("Origin", "https://127.0.0.1:43210") },
		"no Origin":           func(r *http.Request) { r.Header.Del("Origin") },
		"null Origin":         func(r *http.Request) { r.Header.Set("Origin", "null") },
		"cross-site fetch":    func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"same-site, not same": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
	} {
		if w := f.do(http.MethodPost, "/api/v1/session", body, edit); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, w.Code)
		}
	}
	// None of these used the token: it still opens a session.
	f.login()
}

func TestPostMustBeJSON(t *testing.T) {
	f := newFixture(t)
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", ""} {
		w := f.do(http.MethodPost, "/api/v1/session", `{"token":"`+f.token+`"}`, func(r *http.Request) { r.Header.Set("Content-Type", ct) })
		if w.Code != http.StatusUnsupportedMediaType {
			t.Errorf("Content-Type %q: %d, want 415", ct, w.Code)
		}
	}
	w := f.do(http.MethodPost, "/api/v1/session", `{"token":"`+f.token+`"}`, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json; charset=utf-8")
	})
	if w.Code != http.StatusOK {
		t.Errorf("application/json; charset=utf-8: %d, want 200", w.Code)
	}
}

func TestAPINeedsCookieAndHeader(t *testing.T) {
	f := newFixture(t)
	if w := f.status(nil, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", w.Code)
	}
	c, header := f.login()
	if w := f.status(c, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("the cookie alone: %d, want 401", w.Code)
	}
	if w := f.status(nil, header); w.Code != http.StatusUnauthorized {
		t.Errorf("the header alone: %d, want 401", w.Code)
	}
	if w := f.status(&http.Cookie{Name: c.Name, Value: c.Value}, header+"x"); w.Code != http.StatusUnauthorized { //nolint:gosec // G124: a request's cookie
		t.Errorf("a wrong header: %d, want 401", w.Code)
	}
	if w := f.status(&http.Cookie{Name: c.Name, Value: "x" + c.Value}, header); w.Code != http.StatusUnauthorized { //nolint:gosec // G124: a request's cookie
		t.Errorf("a wrong cookie: %d, want 401", w.Code)
	}
	w := f.status(c, header)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"rule_catalog"`) {
		t.Errorf("both: %d %s", w.Code, w.Body)
	}
}

func TestLaunchTokenWorksOnceAndExpires(t *testing.T) {
	f := newFixture(t)
	f.login()
	if w := f.do(http.MethodPost, "/api/v1/session", `{"token":"`+f.token+`"}`, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("a second exchange: %d, want 401", w.Code)
	}
	g := newFixture(t)
	g.clock.t = g.clock.t.Add(launchTTL + time.Second)
	if w := g.do(http.MethodPost, "/api/v1/session", `{"token":"`+g.token+`"}`, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("after ten minutes: %d, want 401", w.Code)
	}
	h := newFixture(t)
	for range maxFailures {
		h.do(http.MethodPost, "/api/v1/session", `{"token":"wrong"}`, nil)
	}
	if w := h.do(http.MethodPost, "/api/v1/session", `{"token":"`+h.token+`"}`, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("after %d wrong tokens the token is dropped: %d, want 401", maxFailures, w.Code)
	}
}

func TestSessionCookie(t *testing.T) {
	f := newFixture(t)
	c, _ := f.login()
	if c.Name != "darb_session_43210" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Errorf("cookie %+v: want darb_session_<port>, HttpOnly, SameSite=Strict, Path=/", c)
	}
	if c.MaxAge != 0 || !c.Expires.IsZero() {
		t.Errorf("cookie %+v: a session cookie has no Max-Age or Expires", c)
	}
	if c.Value == f.token {
		t.Error("the cookie must not be the launch token")
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	f := newFixture(t)
	for name, w := range map[string]*httptest.ResponseRecorder{
		"page":       f.do(http.MethodGet, "/", "", nil),
		"script":     f.do(http.MethodGet, "/app.js", "", nil),
		"not found":  f.do(http.MethodGet, "/nothing", "", nil),
		"401":        f.status(nil, ""),
		"421":        f.do(http.MethodGet, "/", "", func(r *http.Request) { r.Host = "evil.example" }),
		"403":        f.do(http.MethodPost, "/api/v1/session", "{}", func(r *http.Request) { r.Header.Del("Origin") }),
		"OPTIONS":    f.do(http.MethodOptions, "/api/v1/status", "", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }),
		"405":        f.do(http.MethodDelete, "/api/v1/status", "", func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:43210") }),
		"too large":  f.do(http.MethodPost, "/api/v1/session", `{"token":"`+strings.Repeat("a", maxBody)+`"}`, nil),
		"bad method": f.do("PATCH", "/", "", func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:43210") }),
	} {
		h := w.Result().Header
		if got := h.Get("Content-Security-Policy"); got != csp {
			t.Errorf("%s: CSP %q", name, got)
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "data:") {
			t.Errorf("the CSP allows inline code, eval or data: URLs")
		}
		for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Cache-Control"} {
			if h.Get(k) == "" {
				t.Errorf("%s: no %s", name, k)
			}
		}
		for k := range h {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("%s: a CORS header %s", name, k)
			}
		}
		if name == "OPTIONS" && w.Code < 400 {
			t.Errorf("OPTIONS: %d, want an error (no CORS preflight)", w.Code)
		}
		if name == "too large" && w.Code != http.StatusBadRequest && w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("a body over 1 MiB: %d", w.Code)
		}
	}
}

// Nothing secret in a response or a log line: not the launch token after
// its exchange, not the cookie or the header secret in a log, and no AWS key
// pattern anywhere.
func TestNoSecretsInResponsesOrLogs(t *testing.T) {
	f := newFixture(t)
	c, header := f.login()
	bodies := f.status(c, header).Body.String() + f.do(http.MethodGet, "/", "", nil).Body.String() +
		f.do(http.MethodGet, "/app.js", "", nil).Body.String() + f.status(nil, "").Body.String()
	for _, s := range []string{f.token, c.Value, "AKIA", "aws_secret", "aws_access_key"} {
		if strings.Contains(bodies, s) {
			t.Errorf("a response holds %q", s)
		}
	}
	for _, s := range []string{f.token, c.Value, header, "AKIA", "aws_secret"} {
		if strings.Contains(f.logs.String(), s) {
			t.Errorf("the log holds %q", s)
		}
	}
}

// inline: a script element with a body, a style element or attribute, or
// an event handler attribute.
var inline = regexp.MustCompile(`<script>|<style|\sstyle=|\son[a-z]+=`)

// The page loads nothing from elsewhere and runs no inline code: the CSP
// would block it, and the binary must work offline.
func TestAssetsAreSelfContained(t *testing.T) {
	for name := range assets() {
		data, err := web.ReadFile("web/" + name)
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		for _, bad := range []string{"http://", "https://", "//cdn", "fonts.googleapis", "innerHTML", "eval(", "new Function"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s holds %q", name, bad)
			}
		}
		if name == "index.html" && inline.MatchString(s) {
			t.Errorf("index.html has inline script, style or an event handler: %q", inline.FindString(s))
		}
	}
}
