package serve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/r3oof-900/darb/internal/llm"
)

// llmKey is distinctive: every response and the log are scanned for it.
const llmTestKey = "sk-darb-test-" + "5a7c1e93d2f4"

// fakeProvider records the key it was made with and what it was sent.
type fakeProvider struct {
	mu    sync.Mutex
	made  []string // the keys New was given
	sent  []llm.ExplainRequest
	fail  error
	model string
}

func (f *fakeProvider) new(s *LLMSettings, key string) (llm.Explainer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.made = append(f.made, key)
	f.model = s.Model
	if f.model == "" {
		f.model = "fake-default"
	}
	return &fakeExplainer{f: f}, nil
}

type fakeExplainer struct{ f *fakeProvider }

func (e *fakeExplainer) Model() string { return e.f.model }

func (e *fakeExplainer) Explain(_ context.Context, r llm.ExplainRequest) (llm.Explanation, error) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	e.f.sent = append(e.f.sent, r)
	if e.f.fail != nil {
		return llm.Explanation{}, e.f.fail
	}
	jewel := ""
	if len(r.Findings) > 0 {
		jewel = r.Findings[0].Jewel
	}
	return llm.Explanation{Summary: "reads " + jewel, Attack: "steps", Fix: "cut"}, nil
}

// llmFixture: the test report served, the AI explanation configured with
// fake providers, and a session; call sends a request with the session.
type llmFixture struct {
	f      *fixture
	fake   *fakeProvider
	seen   strings.Builder // every response body
	cookie *http.Cookie
	header string
}

func newLLMFixture(t *testing.T, env map[string]EnvKey) *llmFixture {
	t.Helper()
	f, _ := reportFixture(t, testReport())
	fake := &fakeProvider{}
	f.s.llm = newLLMState(LLM{New: fake.new, EnvKeys: env, DefaultModel: "fake-default"})
	x := &llmFixture{f: f, fake: fake}
	x.cookie, x.header = f.login2()
	return x
}

func (x *llmFixture) call(method, path, body string) (code int, out map[string]any) {
	x.f.t.Helper()
	w := x.f.do(method, path, body, func(r *http.Request) {
		r.AddCookie(x.cookie)
		r.Header.Set(sessionHeader, x.header)
		if method != http.MethodGet {
			r.Header.Set("Origin", "http://127.0.0.1:43210")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
		}
	})
	x.seen.Write(w.Body.Bytes())
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// str: a JSON value as a string ("" when it is not one).
func str(v any) string {
	s, _ := v.(string)
	return s
}

// obj: a JSON value as an object (nil when it is not one).
func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func (x *llmFixture) must(method, path, body string, want int) map[string]any {
	x.f.t.Helper()
	code, out := x.call(method, path, body)
	if code != want {
		x.f.t.Fatalf("%s %s: %d %v", method, path, code, out)
	}
	return out
}

const (
	hosted = `{"provider":"openai-compatible","base_url":"https://api.example.com/v1","model":"m1","redact_identifiers":true}`
	other  = `{"provider":"openai-compatible","base_url":"https://other.example.com/v1","model":"m1","redact_identifiers":true}`
	local  = `{"provider":"openai-compatible","base_url":"http://localhost:11434/v1","model":"llama","redact_identifiers":false}`
)

func (x *llmFixture) preview(kind, fp, lang string) map[string]any {
	return x.must(http.MethodPost, "/api/v1/llm/previews", `{"kind":"`+kind+`","fingerprint":"`+fp+`","lang":"`+lang+`"}`, http.StatusOK)
}

// The key goes in, never out: no response, not GET /api/v1/llm, not the
// log; only its last four characters; forget wipes it.
func TestLLMKeyIsNeverReturned(t *testing.T) {
	x := newLLMFixture(t, nil)
	x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
	got := x.must(http.MethodPost, "/api/v1/llm/key", `{"key":"`+llmTestKey+`"}`, http.StatusOK)
	key, _ := got["key"].(map[string]any)
	if key["set"] != true || key["last4"] != llmTestKey[len(llmTestKey)-4:] || key["source"] != "page" || got["ready"] != true {
		t.Fatalf("%v", got)
	}
	x.must(http.MethodGet, "/api/v1/llm", "", http.StatusOK)
	pv := x.preview("finding", "fp-critical", "en")
	x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(pv["id"])+`","consent":true}`, http.StatusOK)
	x.must(http.MethodPost, "/api/v1/llm/test", `{}`, http.StatusOK)
	if x.fake.made[0] != llmTestKey {
		t.Fatal("the provider did not get the key")
	}
	got = x.must(http.MethodDelete, "/api/v1/llm/key", "", http.StatusOK)
	if k, _ := got["key"].(map[string]any); k["set"] != false || got["ready"] != false || got["not_ready"] != LLMNotReady {
		t.Fatalf("forget: %v", got)
	}
	if strings.Contains(x.seen.String(), llmTestKey) || strings.Contains(x.f.logs.String(), llmTestKey) {
		t.Fatal("the key is in a response or the log")
	}
	if code, out := x.call(http.MethodPost, "/api/v1/llm/previews", `{"kind":"summary","fingerprint":"","lang":"en"}`); code != http.StatusConflict || out["code"] != LLMNotReady {
		t.Fatalf("after forget: %d %v", code, out)
	}
}

// Every AI route needs the session.
func TestLLMNeedsASession(t *testing.T) {
	x := newLLMFixture(t, nil)
	for _, r := range [][2]string{
		{http.MethodGet, "/api/v1/llm"},
		{http.MethodPost, "/api/v1/llm/settings"},
		{http.MethodPost, "/api/v1/llm/key"},
		{http.MethodDelete, "/api/v1/llm/key"},
		{http.MethodPost, "/api/v1/llm/test"},
		{http.MethodPost, "/api/v1/llm/previews"},
		{http.MethodPost, "/api/v1/llm/explanations"},
	} {
		w := x.f.do(r[0], r[1], `{"key":"`+llmTestKey+`"}`, func(q *http.Request) {
			q.Header.Set("Origin", "http://127.0.0.1:43210")
			q.Header.Set("Sec-Fetch-Site", "same-origin")
		})
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: %d", r[0], r[1], w.Code)
		}
	}
	if b := x.must(http.MethodGet, "/api/v1/llm", "", http.StatusOK); obj(b["key"])["set"] != false {
		t.Fatal("a key was kept without a session")
	}
}

// The server sends nothing without this session's consent for the
// preview's provider and host, and asks again when either changes.
func TestLLMConsentIsEnforcedByTheServer(t *testing.T) {
	x := newLLMFixture(t, map[string]EnvKey{"openai-compatible": {Name: "DARB_LLM_API_KEY", Value: llmTestKey}})
	x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
	pv := x.preview("finding", "fp-critical", "en")
	if pv["consented"] != false || pv["host"] != "api.example.com" || pv["local"] != false {
		t.Fatalf("%v", pv)
	}
	id := str(pv["id"])
	if code, out := x.call(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+id+`","consent":false}`); code != http.StatusConflict || out["code"] != LLMConsentRequired {
		t.Fatalf("no consent: %d %v", code, out)
	}
	if len(x.fake.sent) != 0 {
		t.Fatal("sent without consent")
	}
	got := x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+id+`","consent":true}`, http.StatusOK)
	if got["ai_generated"] != true || got["model"] != "m1" {
		t.Fatalf("%v", got)
	}
	// Sent once.
	if code, out := x.call(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+id+`","consent":true}`); code != http.StatusNotFound || out["code"] != LLMNoPreview {
		t.Fatalf("sent twice: %d %v", code, out)
	}
	// The consent holds for this destination ...
	pv = x.preview("summary", "", "en")
	if pv["consented"] != true {
		t.Fatal("consent not kept")
	}
	x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(pv["id"])+`","consent":false}`, http.StatusOK)
	// ... and a preview of before a host change is refused; the new host
	// needs consent again, and so does the old one after it.
	stale := x.preview("finding", "fp-high", "en")
	x.must(http.MethodPost, "/api/v1/llm/settings", other, http.StatusOK)
	if code, out := x.call(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(stale["id"])+`","consent":true}`); code != http.StatusConflict || out["code"] != LLMChanged {
		t.Fatalf("stale preview: %d %v", code, out)
	}
	for _, s := range []string{other, hosted} {
		x.must(http.MethodPost, "/api/v1/llm/settings", s, http.StatusOK)
		pv = x.preview("finding", "fp-high", "en")
		if pv["consented"] != false {
			t.Fatalf("%s: consent kept across a host change", s)
		}
		if code, _ := x.call(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(pv["id"])+`","consent":false}`); code != http.StatusConflict {
			t.Fatalf("%s: sent without consent", s)
		}
	}
	// Another session has its own consents.
	x.cookie, x.header = x.f.login2()
	pv = x.preview("finding", "fp-high", "en")
	if pv["consented"] != false {
		t.Fatal("consent shared between sessions")
	}
	if len(x.fake.sent) != 2 {
		t.Fatalf("sent %d requests, want 2", len(x.fake.sent))
	}
}

// What the page shows is what is sent: the payload is the prepared
// request; identifiers are tokens unless the setting is off; the answer
// comes back with them restored, in the language asked for.
func TestLLMPreviewIsWhatIsSent(t *testing.T) {
	x := newLLMFixture(t, map[string]EnvKey{"openai-compatible": {Name: "DARB_LLM_API_KEY", Value: llmTestKey}})
	x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
	pv := x.preview("finding", "fp-critical", "ar")
	payload := str(pv["payload"])
	if strings.Contains(payload, tBucket) || pv["redacted_identifiers"] != true {
		t.Fatalf("identifiers not tokens: %s", payload)
	}
	got := x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(pv["id"])+`","consent":true}`, http.StatusOK)
	sent, _ := json.Marshal(x.fake.sent[0])
	if string(sent) != payload || x.fake.sent[0].Language != "ar" {
		t.Fatalf("sent %s\nshown %s (language %q)", sent, payload, x.fake.sent[0].Language)
	}
	if got["summary"] != "reads "+tBucket {
		t.Fatalf("not restored: %v", got)
	}
	x.must(http.MethodPost, "/api/v1/llm/settings", local, http.StatusOK)
	pv = x.preview("finding", "fp-critical", "en")
	if !strings.Contains(str(pv["payload"]), tBucket) || pv["local"] != true || pv["host"] != "localhost:11434" {
		t.Fatalf("redaction off, local: %v", pv)
	}
	if code, out := x.call(http.MethodPost, "/api/v1/llm/previews", `{"kind":"finding","fingerprint":"nope","lang":"en"}`); code != http.StatusNotFound || out["code"] != LLMNoFinding {
		t.Fatalf("unknown finding: %d %v", code, out)
	}
	if code, _ := x.call(http.MethodPost, "/api/v1/llm/previews", `{"kind":"finding","fingerprint":"fp-critical","lang":"fr"}`); code != http.StatusBadRequest {
		t.Fatal("unknown language accepted")
	}
}

// The page's key is for the provider and host it was given for: a change
// forgets it, so it never goes to another host.
func TestLLMKeyIsBoundToItsHost(t *testing.T) {
	x := newLLMFixture(t, nil)
	x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
	x.must(http.MethodPost, "/api/v1/llm/key", `{"key":"`+llmTestKey+`"}`, http.StatusOK)
	got := x.must(http.MethodPost, "/api/v1/llm/settings", other, http.StatusOK)
	if obj(got["key"])["set"] != false || got["ready"] != false {
		t.Fatalf("the key followed the host: %v", got)
	}
	if code, _ := x.call(http.MethodPost, "/api/v1/llm/test", `{}`); code != http.StatusConflict {
		t.Fatal("tested without a key")
	}
	if len(x.fake.made) != 0 {
		t.Fatal("a provider was made")
	}
}

// A key from the environment is used, shown by its variable's name, and
// forgotten on request; a model on this machine needs no key.
func TestLLMEnvironmentKeyAndLocalModel(t *testing.T) {
	x := newLLMFixture(t, map[string]EnvKey{"anthropic": {Name: "ANTHROPIC_API_KEY", Value: llmTestKey}})
	got := x.must(http.MethodGet, "/api/v1/llm", "", http.StatusOK)
	k := obj(got["key"])
	if got["ready"] != true || k["source"] != "env" || k["env_name"] != "ANTHROPIC_API_KEY" || got["host"] != "api.anthropic.com" || obj(got["settings"])["redact_identifiers"] != true {
		t.Fatalf("%v", got)
	}
	x.must(http.MethodDelete, "/api/v1/llm/key", "", http.StatusOK)
	if got = x.must(http.MethodGet, "/api/v1/llm", "", http.StatusOK); got["ready"] != false {
		t.Fatal("the environment key was not forgotten")
	}
	got = x.must(http.MethodPost, "/api/v1/llm/settings", local, http.StatusOK)
	if got["ready"] != true || got["local"] != true {
		t.Fatalf("local model: %v", got)
	}
	if strings.Contains(x.seen.String(), llmTestKey) {
		t.Fatal("the key is in a response")
	}
}

// Test connection sends no report data, and its failure says why without
// the key.
func TestLLMTestConnection(t *testing.T) {
	x := newLLMFixture(t, nil)
	x.must(http.MethodPost, "/api/v1/llm/settings", hosted, http.StatusOK)
	x.must(http.MethodPost, "/api/v1/llm/key", `{"key":"`+llmTestKey+`"}`, http.StatusOK)
	got := x.must(http.MethodPost, "/api/v1/llm/test", `{}`, http.StatusOK)
	if got["ok"] != true || got["model"] != "m1" {
		t.Fatalf("%v", got)
	}
	b, _ := json.Marshal(x.fake.sent[0])
	if strings.Contains(string(b), "fp-") || strings.Contains(string(b), tBucket) || !strings.Contains(string(b), "DARB-TEST-000") {
		t.Fatalf("report data in the test: %s", b)
	}
	x.fake.fail = errors.New("HTTP 401 bad key " + llmTestKey)
	got = x.must(http.MethodPost, "/api/v1/llm/test", `{}`, http.StatusOK)
	if got["ok"] != false || !strings.Contains(str(got["reason"]), "HTTP 401 bad key [key]") {
		t.Fatalf("%v", got)
	}
	x.fake.fail = errors.New("down")
	pv := x.preview("finding", "fp-critical", "en")
	got = x.must(http.MethodPost, "/api/v1/llm/explanations", `{"id":"`+str(pv["id"])+`","consent":true}`, http.StatusOK)
	if got["ai_generated"] != false || !strings.Contains(str(got["note"]), "down") || got["summary"] != nil {
		t.Fatalf("failure: %v", got)
	}
	if strings.Contains(x.seen.String(), llmTestKey) {
		t.Fatal("the key is in a response")
	}
}

// Settings are checked; no error repeats the URL.
func TestLLMSettingsAreChecked(t *testing.T) {
	x := newLLMFixture(t, nil)
	for _, body := range []string{
		`{"provider":"openai","base_url":"","model":"","redact_identifiers":true}`,
		`{"provider":"openai-compatible","base_url":"http://api.example.com/v1","model":"m","redact_identifiers":true}`,
		`{"provider":"openai-compatible","base_url":"https://u:` + llmTestKey + `@api.example.com/v1","model":"m","redact_identifiers":true}`,
		`{"provider":"anthropic","base_url":"https://api.example.com","model":"","redact_identifiers":true}`,
		`{"provider":"anthropic","base_url":"","model":"a\nb","redact_identifiers":true}`,
		`{"provider":"anthropic","key":"x"}`,
	} {
		code, out := x.call(http.MethodPost, "/api/v1/llm/settings", body)
		if code != http.StatusBadRequest || out["code"] != LLMBadSettings || strings.Contains(str(out["error"]), "example.com") {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	if strings.Contains(x.seen.String(), llmTestKey) {
		t.Fatal("the key is in a response")
	}
	for _, body := range []string{`{"key":""}`, `{"key":"a b"}`, `{"key":"x","other":1}`} {
		if code, out := x.call(http.MethodPost, "/api/v1/llm/key", body); code != http.StatusBadRequest || out["code"] != LLMBadKey {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
}

// Without a provider factory (no LLM wired), the feature is off.
func TestLLMOff(t *testing.T) {
	f, get := reportFixture(t, testReport())
	_ = f
	code, raw := get("/api/v1/llm")
	var b llmBody
	if code != http.StatusOK || json.Unmarshal(raw, &b) != nil || b.Available || b.NotReady != LLMOff {
		t.Fatalf("%d %s", code, raw)
	}
}
