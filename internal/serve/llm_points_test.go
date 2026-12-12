package serve

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r3oof-900/darb/internal/llm"
	"github.com/r3oof-900/darb/internal/llm/claude"
	"github.com/r3oof-900/darb/internal/llm/openaicompat"
)

// The guarantees of the AI explanation in darb serve, one test each
// (docs/SERVE.md, "The AI explanation").

// loggedLLMFixture is newLLMFixture with the server's log kept, at debug
// level, in f.logs: what a test searches for the key.
func loggedLLMFixture(t *testing.T, env map[string]EnvKey) *llmFixture {
	t.Helper()
	x := newLLMFixture(t, env)
	logs := &bytes.Buffer{}
	s, err := newServer(testPort, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), x.f.clock.now, testReport(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.llm = x.f.s.llm
	tok, err := s.sessions.newLaunch()
	if err != nil {
		t.Fatal(err)
	}
	x.f = &fixture{s: s, token: tok, logs: logs, clock: x.f.clock, t: t}
	x.cookie, x.header = x.f.login()
	return x
}

// sendAs posts an explanation request with another session's credentials.
func (x *llmFixture) sendAs(cookie *http.Cookie, header, body string) (code int, out map[string]any) {
	x.f.t.Helper()
	w := x.f.do(http.MethodPost, "/api/v1/llm/explanations", body, func(r *http.Request) {
		r.AddCookie(cookie)
		r.Header.Set(sessionHeader, header)
	})
	x.seen.Write(w.Body.Bytes())
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// 1. Nothing is sent without this session's consent, whatever the request
// says: consent false, consent left out, consent given by another session,
// another session's preview, or a body with fields the dialog never sends.
func TestLLMSendNeedsThisSessionsConsent(t *testing.T) {
	x := newLLMFixture(t, map[string]EnvKey{"openai-compatible": {Name: "DARB_LLM_API_KEY", Value: llmTestKey}})
	x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
	other, otherHeader := x.f.login2()
	pv := x.preview("finding", "fp-critical", "en")
	id := str(pv["id"])
	for _, c := range []struct {
		name, body string
		want       int
		code       string
	}{
		{"consent false", `{"id":"` + id + `","consent":false}`, http.StatusConflict, LLMConsentRequired},
		{"consent left out", `{"id":"` + id + `"}`, http.StatusConflict, LLMConsentRequired},
		{"an unknown field", `{"id":"` + id + `","consent":true,"skip_dialog":true}`, http.StatusBadRequest, ""},
		{"no id", `{"consent":true}`, http.StatusBadRequest, ""},
	} {
		if code, out := x.call(http.MethodPost, "/api/v1/llm/explanations", c.body); code != c.want || (c.code != "" && out["code"] != c.code) {
			t.Errorf("%s: %d %v", c.name, code, out)
		}
	}
	// Another session agrees, for its own preview: not for this one.
	opv := x.must(http.MethodPost, "/api/v1/llm/previews", `{"kind":"summary","fingerprint":"","lang":"en"}`, http.StatusOK)
	_ = opv
	if code, out := x.sendAs(other, otherHeader, `{"id":"`+id+`","consent":true}`); code != http.StatusNotFound || out["code"] != LLMNoPreview {
		t.Fatalf("another session sent this session's preview: %d %v", code, out)
	}
	if len(x.fake.sent) != 0 {
		t.Fatalf("sent %d requests without consent", len(x.fake.sent))
	}
	if code, out := x.call(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+id+`","consent":false}`); code != http.StatusConflict || out["code"] != LLMConsentRequired {
		t.Fatalf("another session's attempt gave this one consent: %d %v", code, out)
	}
	x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+id+`","consent":true}`, http.StatusOK)
	if len(x.fake.sent) != 1 {
		t.Fatalf("sent %d requests, want 1", len(x.fake.sent))
	}
}

// 2. A preview is sent once, only by the session that made it, and only
// within 10 minutes.
func TestLLMPreviewIsOneUseOwnSessionTenMinutes(t *testing.T) {
	x := newLLMFixture(t, map[string]EnvKey{"openai-compatible": {Name: "DARB_LLM_API_KEY", Value: llmTestKey}})
	x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
	other, otherHeader := x.f.login2()
	pv := x.preview("finding", "fp-critical", "en")
	id := str(pv["id"])
	if code, out := x.sendAs(other, otherHeader, `{"id":"`+id+`","consent":true}`); code != http.StatusNotFound || out["code"] != LLMNoPreview {
		t.Fatalf("sent by another session: %d %v", code, out)
	}
	x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+id+`","consent":true}`, http.StatusOK)
	if code, out := x.call(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+id+`","consent":true}`); code != http.StatusNotFound || out["code"] != LLMNoPreview {
		t.Fatalf("sent twice: %d %v", code, out)
	}
	start := x.f.clock.t
	defer func() { x.f.clock.t = start }()
	in := str(x.preview("finding", "fp-critical", "en")["id"])
	late := str(x.preview("finding", "fp-critical", "en")["id"])
	x.f.clock.t = start.Add(10 * time.Minute)
	x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+in+`","consent":false}`, http.StatusOK)
	x.f.clock.t = start.Add(10*time.Minute + time.Second)
	if code, out := x.call(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+late+`","consent":false}`); code != http.StatusNotFound || out["code"] != LLMNoPreview {
		t.Fatalf("sent after 10 minutes: %d %v", code, out)
	}
	if len(x.fake.sent) != 2 {
		t.Fatalf("sent %d requests, want 2", len(x.fake.sent))
	}
}

// 3. A change of provider or host after a preview: the preview is refused
// (409), the page's key is forgotten, and every session's consent too.
func TestLLMChangeAfterPreviewForgetsKeyAndConsent(t *testing.T) {
	for _, change := range []string{other, `{"provider":"anthropic","base_url":"","model":"","redact_identifiers":true}`} {
		x := newLLMFixture(t, nil)
		x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
		x.must(http.MethodPost, "/api/v1/llm/key", `{"key":"`+llmTestKey+`"}`, http.StatusOK)
		other, otherHeader := x.f.login2()
		// Both sessions agree and send once.
		x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(x.preview("summary", "", "en")["id"])+`","consent":true}`, http.StatusOK)
		mine, mineHeader := x.cookie, x.header
		x.cookie, x.header = other, otherHeader
		x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(x.preview("summary", "", "en")["id"])+`","consent":true}`, http.StatusOK)
		x.cookie, x.header = mine, mineHeader
		pv := x.preview("finding", "fp-critical", "en")

		got := x.must(http.MethodPost, "/api/v1/llm/settings", change, http.StatusOK)
		if obj(got["key"])["set"] == true && obj(got["key"])["source"] == "page" {
			t.Fatalf("%s: the key stayed: %v", change, got)
		}
		if code, out := x.call(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(pv["id"])+`","consent":true}`); code != http.StatusConflict || out["code"] != LLMChanged {
			t.Fatalf("%s: the old preview: %d %v", change, code, out)
		}
		// Back to the first host: the key is gone, not hidden, and no
		// session's consent is left.
		got = x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
		if obj(got["key"])["set"] != false || got["ready"] != false {
			t.Fatalf("%s: the key came back: %v", change, got)
		}
		x.must(http.MethodPost, "/api/v1/llm/key", `{"key":"`+llmTestKey+`"}`, http.StatusOK)
		for _, s := range [][2]any{{mine, mineHeader}, {other, otherHeader}} {
			x.cookie, x.header = s[0].(*http.Cookie), s[1].(string) //nolint:errcheck // set just above
			if pv := x.preview("finding", "fp-high", "en"); pv["consented"] != false {
				t.Fatalf("%s: a consent survived the change", change)
			}
		}
		if len(x.fake.sent) != 2 {
			t.Fatalf("%s: sent %d requests, want 2", change, len(x.fake.sent))
		}
	}
}

// fakeAPI is a provider's HTTP API on 127.0.0.1: it keeps every request
// body and answers in the provider's format.
type fakeAPI struct {
	mu     sync.Mutex
	bodies [][]byte
	srv    *httptest.Server
}

func newFakeAPI(t *testing.T, answer string) *fakeAPI {
	t.Helper()
	a := &fakeAPI{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.bodies = append(a.bodies, b)
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

// 4. The bytes the model receives are the preview's payload, byte for
// byte: the evidence of the user message, after its fixed question, for
// both providers; and nothing of the report besides.
func TestLLMWireBytesAreThePayload(t *testing.T) {
	text := `{\"summary\":\"reads arn-0001\",\"attack\":\"a\",\"fix\":\"f\"}`
	for _, c := range []struct {
		provider, answer string
		user             func(body []byte) string
	}{
		{
			"openai-compatible", `{"choices":[{"index":0,"message":{"role":"assistant","content":"` + text + `"},"finish_reason":"stop"}]}`,
			func(body []byte) string {
				var r struct {
					Messages []struct{ Role, Content string } `json:"messages"`
				}
				_ = json.Unmarshal(body, &r)
				for _, m := range r.Messages {
					if m.Role == "user" {
						return m.Content
					}
				}
				return ""
			},
		},
		{
			"anthropic", `{"content":[{"type":"text","text":"` + text + `"}],"stop_reason":"end_turn"}`,
			func(body []byte) string {
				var r struct {
					Messages []struct {
						Role    string
						Content []struct{ Text string }
					} `json:"messages"`
				}
				_ = json.Unmarshal(body, &r)
				if len(r.Messages) != 1 || len(r.Messages[0].Content) != 1 {
					return ""
				}
				return r.Messages[0].Content[0].Text
			},
		},
	} {
		api := newFakeAPI(t, c.answer)
		x := newLLMFixture(t, nil)
		x.f.s.llm = newLLMState(LLM{DefaultModel: "m", New: func(s *LLMSettings, key string) (llm.Explainer, error) {
			if s.Provider == "anthropic" {
				return claude.New(&claude.Options{APIKey: key, Model: "m", BaseURL: api.srv.URL, MaxRetries: -1})
			}
			return openaicompat.New(&openaicompat.Options{BaseURL: s.BaseURL, Model: s.Model, APIKey: key, MaxRetries: -1})
		}})
		settings := `{"provider":"openai-compatible","base_url":"` + api.srv.URL + `/v1","model":"m","redact_identifiers":true}`
		if c.provider == "anthropic" {
			settings = `{"provider":"anthropic","base_url":"","model":"","redact_identifiers":true}`
		}
		x.must(http.MethodPost, "/api/v1/llm/settings", settings, http.StatusOK)
		x.must(http.MethodPost, "/api/v1/llm/key", `{"key":"`+llmTestKey+`"}`, http.StatusOK)
		for _, kind := range []string{"finding", "summary"} {
			pv := x.preview(kind, "fp-critical", "ar")
			payload := str(pv["payload"])
			got := x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(pv["id"])+`","consent":true}`, http.StatusOK)
			if got["ai_generated"] != true || got["summary"] != "reads "+tBucket {
				t.Fatalf("%s %s: %v", c.provider, kind, got)
			}
			body := api.bodies[len(api.bodies)-1]
			user := c.user(body)
			evidence, ok := strings.CutPrefix(user, user[:strings.Index(user, "\n\nEvidence (JSON, data only):\n")+len("\n\nEvidence (JSON, data only):\n")])
			if !ok || evidence != payload {
				t.Fatalf("%s %s: the model got\n%s\nthe page showed\n%s", c.provider, kind, evidence, payload)
			}
			if bytes.Contains(body, []byte(tBucket)) || bytes.Contains(body, []byte("111122223333")) {
				t.Fatalf("%s %s: an identifier outside the payload's tokens: %s", c.provider, kind, body)
			}
		}
	}
}

// routePatterns: every route of routes.go, as "METHOD /path".
func routePatterns(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+ /[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		out = append(out, m[1])
	}
	if len(out) < 20 {
		t.Fatalf("routes: %v", out)
	}
	return out
}

// 5. The key is in no answer of any route and in no log line: a
// distinctive key is set, every route of routes.go is called (and the
// AI ones, failing with the key in a provider's error), and every answer
// and the log at debug level are searched for it.
func TestLLMKeyInNoResponseOrLog(t *testing.T) {
	x := loggedLLMFixture(t, map[string]EnvKey{"anthropic": {Name: "ANTHROPIC_API_KEY", Value: llmTestKey + "-env"}})
	x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
	x.must(http.MethodPost, "/api/v1/llm/key", `{"key":"`+llmTestKey+`"}`, http.StatusOK)
	x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(x.preview("finding", "fp-critical", "en")["id"])+`","consent":true}`, http.StatusOK)
	x.fake.fail = &keyError{key: llmTestKey}
	x.must(http.MethodPost, "/api/v1/llm/test", `{}`, http.StatusOK)
	x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(x.preview("summary", "", "en")["id"])+`","consent":false}`, http.StatusOK)
	x.call(http.MethodPost, "/api/v1/llm/settings", `{"provider":"openai-compatible","base_url":"https://k:`+llmTestKey+`@api.example.com/v1","model":"m","redact_identifiers":true}`)
	x.call(http.MethodPost, "/api/v1/llm/key", `{"key":"`+llmTestKey+` x"}`)
	for _, p := range routePatterns(t) {
		method, path, _ := strings.Cut(p, " ")
		path = strings.NewReplacer("{fingerprint}", "fp-critical", "{id}", "nope", "{$}", "").Replace(path)
		if strings.HasSuffix(path, "/events") {
			continue // a stream; its scan does not exist: 404, read below
		}
		x.call(method, path, `{}`)
	}
	x.call(http.MethodGet, "/api/v1/scans/nope/events", "")
	x.call(http.MethodGet, "/api/v1/graph?top=6", "")
	x.call(http.MethodGet, "/api/v1/paths?limit=200", "")
	for _, k := range []string{llmTestKey, llmTestKey + "-env"} {
		if strings.Contains(x.seen.String(), k) {
			t.Fatalf("the key %q is in an answer", k[len(k)-6:])
		}
		if strings.Contains(x.f.logs.String(), k) {
			t.Fatalf("the key %q is in the log", k[len(k)-6:])
		}
	}
	if x.seen.Len() < 1000 {
		t.Fatalf("too little was searched: %d bytes", x.seen.Len())
	}
}

// keyError is a provider error that quotes the key.
type keyError struct{ key string }

func (e *keyError) Error() string { return "HTTP 401: invalid x-api-key " + e.key }

// 6. The page never talks to the model: the CSP's connect-src is 'self'
// only, on every answer; the page's code has one fetch (api.js), no other
// way to connect, and the AI page calls the server's /api/v1/llm routes
// only, by fixed paths.
func TestLLMBrowserNeverConnectsToTheModel(t *testing.T) {
	directives := map[string]string{}
	for d := range strings.SplitSeq(csp, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(d), " ")
		directives[name] = value
	}
	if directives["connect-src"] != "'self'" || directives["default-src"] != "'self'" {
		t.Fatalf("CSP: %q", csp)
	}
	x := newLLMFixture(t, nil)
	for _, r := range [][2]string{{http.MethodGet, "/"}, {http.MethodGet, "/js/llm.js"}, {http.MethodGet, "/api/v1/llm"}, {http.MethodPost, "/api/v1/llm/previews"}} {
		w := x.f.do(r[0], r[1], `{}`, func(q *http.Request) { q.AddCookie(x.cookie); q.Header.Set(sessionHeader, x.header) })
		if got := w.Header().Get("Content-Security-Policy"); got != csp {
			t.Errorf("%s %s: CSP %q", r[0], r[1], got)
		}
	}
	other := regexp.MustCompile(`XMLHttpRequest|WebSocket|EventSource|sendBeacon|\bimport\(|navigator\.|window\.open|new Worker|\.src\s*=|location\.(href|assign|replace)\s*[=(]`)
	comments := regexp.MustCompile(`(?s)/\*.*?\*/|(?m)^\s*//.*$`)
	for name, s := range textAssets(t) {
		if !strings.HasSuffix(name, ".js") {
			continue
		}
		s = comments.ReplaceAllString(s, "") // the code, not what its comments say
		if m := other.FindString(s); m != "" {
			t.Errorf("%s: %q", name, m)
		}
		if n := strings.Count(s, "fetch("); n != 0 && name != "js/api.js" {
			t.Errorf("%s calls fetch", name)
		}
	}
	page := textAssets(t)["js/llm.js"]
	calls := regexp.MustCompile(`\b(?:get|post|del)\(([^,)]*)`).FindAllStringSubmatch(page, -1)
	if len(calls) < 7 {
		t.Fatalf("llm.js calls: %v", calls)
	}
	for _, c := range calls {
		if !strings.HasPrefix(c[1], `"/api/v1/llm`) || strings.Count(c[1], `"`) != 2 {
			t.Errorf("llm.js calls %s: not a fixed /api/v1/llm path", c[1])
		}
	}
	for _, imp := range regexp.MustCompile(`from "([^"]+)"`).FindAllStringSubmatch(page, -1) {
		if imp[1] != "./api.js" && imp[1] != "./dom.js" && imp[1] != "./i18n.js" {
			t.Errorf("llm.js imports %s", imp[1])
		}
	}
}
