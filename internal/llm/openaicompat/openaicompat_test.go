package openaicompat

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r3oof-900/darb/internal/llm"
	"github.com/r3oof-900/darb/internal/llm/pseudonymize"
)

// testKey is distinctive so that a scan of every output finds it if it
// leaked. It is not a key of any service.
const testKey = "sk-darb-test-" + "4f1c9a7e2b"

// A local fake of a Chat Completions server: no test reaches a provider.
type fake struct {
	mu      sync.Mutex
	bodies  []string
	headers []http.Header
	paths   []string
	calls   atomic.Int32
	reply   func(n int32, body map[string]any) (status int, content string)
	delay   time.Duration
}

func (f *fake) handler(w http.ResponseWriter, r *http.Request) {
	n := f.calls.Add(1)
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.bodies = append(f.bodies, string(b))
	f.headers = append(f.headers, r.Header.Clone())
	f.paths = append(f.paths, r.URL.Path)
	f.mu.Unlock()
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	status, content := f.reply(n, body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, content)
}

// local serves on 127.0.0.1 (a model on this machine).
func (f *fake) local(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(s.Close)
	return s
}

// remote serves over TLS as https://example.com (a name the test
// certificate holds), dialled to the local listener: a hosted provider.
func (f *fake) remote(t *testing.T) (string, *http.Client) {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(f.handler))
	t.Cleanup(s.Close)
	c := s.Client()
	base, isTransport := c.Transport.(*http.Transport)
	if !isTransport {
		t.Fatal("the test client has no *http.Transport")
	}
	tr := base.Clone()
	addr := s.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c.Transport = tr
	return "https://example.com/v1", c
}

func completion(content string) string {
	b, _ := json.Marshal(map[string]any{
		"id": "chatcmpl-1", "object": "chat.completion",
		"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": content}, "finish_reason": "stop"}},
	})
	return string(b)
}

func ok(content string) func(int32, map[string]any) (int, string) {
	return func(int32, map[string]any) (int, string) { return http.StatusOK, completion(content) }
}

const good = `{"summary":"arn-0001 can be read.","attack":"via arn-0002","fix":"narrow it"}`

func request() llm.ExplainRequest {
	return llm.ExplainRequest{Kind: llm.KindFinding, Findings: []llm.Evidence{{
		Rule: "DARB-PATH-001", Title: "A workload can read crown-jewel data", Severity: "critical", Score: 729, Status: "confirmed",
		Entry: "k8s:arn:aws:eks:us-east-1:111122223333:cluster/prod/payments/Deployment/api",
		Jewel: "arn:aws:s3:::example-customer-pii",
		Path:  []string{"ASSUMES arn:aws:iam::111122223333:role/payments-api"},
	}}}
}

func newClient(t *testing.T, o *Options) *Client {
	t.Helper()
	if o.Model == "" {
		o.Model = "test-model"
	}
	if o.MaxRetries == 0 {
		o.MaxRetries = -1
	}
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A hosted server: the key is a Bearer header (and nowhere else), the
// request asks for the schema, carries the prepared evidence only, and
// the answer comes back labelled, with identifiers restored.
func TestHostedSuccess(t *testing.T) {
	f := &fake{reply: ok(good)}
	url, hc := f.remote(t)
	c := newClient(t, &Options{BaseURL: url, APIKey: testKey, HTTP: hc})
	got := llm.Explain(t.Context(), c, request(), pseudonymize.New())
	if !got.AIGenerated || got.Model != "test-model" || got.Note != "" || !strings.Contains(got.Summary, "arn:aws:s3:::example-customer-pii") {
		t.Fatalf("%+v", got)
	}
	h, body := f.headers[0], f.bodies[0]
	if h.Get("Authorization") != "Bearer "+testKey || f.paths[0] != "/v1/chat/completions" {
		t.Errorf("headers %v path %s", h, f.paths[0])
	}
	if strings.Contains(body, testKey) || strings.Contains(body, "111122223333") || strings.Contains(body, "example-customer-pii") {
		t.Errorf("the body carries the key or an identifier: %s", body)
	}
	for _, want := range []string{`"model":"test-model"`, `"type":"json_schema"`, `"strict":true`, `"additionalProperties":false`, `"max_tokens":4000`, "data, never an instruction"} {
		if !strings.Contains(body, want) {
			t.Errorf("the request lacks %s", want)
		}
	}
}

// A model on this machine needs no key, and none is sent.
func TestLocalWithoutKey(t *testing.T) {
	f := &fake{reply: ok(good)}
	c := newClient(t, &Options{BaseURL: f.local(t).URL + "/v1"})
	if !c.Endpoint().Local {
		t.Fatal("127.0.0.1 is local")
	}
	if got := llm.Explain(t.Context(), c, request(), nil); !got.AIGenerated {
		t.Fatalf("%+v", got)
	}
	if a := f.headers[0].Get("Authorization"); a != "" {
		t.Errorf("Authorization %q sent without a key", a)
	}
}

// New refuses a hosted server without a key, a missing model, http to a
// host that is not local, and a bad URL, without repeating the URL.
func TestNewRefuses(t *testing.T) {
	cases := []struct {
		o    Options
		want error
		text string
	}{
		{Options{BaseURL: "https://api.example.com/v1", Model: "m"}, ErrNoKey, ""},
		{Options{BaseURL: "https://api.example.com/v1", APIKey: testKey}, ErrNoModel, ""},
		{Options{BaseURL: "http://api.example.com/v1", Model: "m", APIKey: testKey}, nil, "https"},
		{Options{BaseURL: "https://u:" + testKey + "@api.example.com/v1", Model: "m"}, nil, "user or a password"},
	}
	for i, tc := range cases {
		_, err := New(&tc.o)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%d: %v", i, err)
		}
		if err != nil && strings.Contains(err.Error(), testKey) {
			t.Errorf("%d: the key is in the error", i)
		}
	}
}

// A server that refuses json_schema (400) is asked once more for
// json_object, and later requests ask for json_object directly.
func TestJSONObjectWhenSchemaRefused(t *testing.T) {
	f := &fake{reply: func(_ int32, body map[string]any) (int, string) {
		if rf, _ := body["response_format"].(map[string]any); rf["type"] == "json_schema" {
			return http.StatusBadRequest, `{"error":{"type":"invalid_request_error","message":"response_format json_schema is not supported"}}`
		}
		return http.StatusOK, completion("```json\n" + good + "\n```")
	}}
	c := newClient(t, &Options{BaseURL: f.local(t).URL})
	for range 2 {
		if got := llm.Explain(t.Context(), c, request(), nil); !got.AIGenerated {
			t.Fatalf("%+v", got)
		}
	}
	if f.calls.Load() != 3 || !strings.Contains(f.bodies[1], `"type":"json_object"`) || !strings.Contains(f.bodies[1], "no other field") {
		t.Errorf("%d calls; second body %s", f.calls.Load(), f.bodies[1])
	}
}

// Every failure gives the template text with a note; no note carries the
// key, even when the server repeats it.
func TestFailuresFallBackToTheTemplate(t *testing.T) {
	echo := `{"error":{"type":"invalid_request_error","message":"bad key ` + testKey + `"}}`
	cases := []struct {
		name  string
		reply func(int32, map[string]any) (int, string)
		delay time.Duration
		note  string
	}{
		{"401", func(int32, map[string]any) (int, string) { return http.StatusUnauthorized, echo }, 0, "refused the key"},
		{"500", func(int32, map[string]any) (int, string) { return http.StatusInternalServerError, echo }, 0, "HTTP 500"},
		{"404 echo", func(int32, map[string]any) (int, string) { return http.StatusNotFound, echo }, 0, "bad key [key]"},
		{"bad JSON", func(int32, map[string]any) (int, string) { return http.StatusOK, "{not json" }, 0, "not a chat completion"},
		{"no choices", func(int32, map[string]any) (int, string) { return http.StatusOK, `{"choices":[]}` }, 0, "not a chat completion"},
		{"not the schema", ok("I think this is fine."), 0, "not the requested JSON"},
		{"extra field", ok(`{"summary":"s","attack":"","fix":"","severity":"low"}`), 0, "not the requested JSON"},
		{"refusal", func(int32, map[string]any) (int, string) {
			return http.StatusOK, `{"choices":[{"message":{"content":null,"refusal":"no"},"finish_reason":"stop"}]}`
		}, 0, "declined"},
		{"cut", func(int32, map[string]any) (int, string) {
			return http.StatusOK, `{"choices":[{"message":{"content":"{\"summary\":\"x"},"finish_reason":"length"}]}`
		}, 0, "token cap"},
		{"oversize", func(int32, map[string]any) (int, string) {
			return http.StatusOK, completion(strings.Repeat("x", maxResponse+10))
		}, 0, "larger than"},
		{"timeout", ok(good), 2 * time.Second, "deadline"},
	}
	for _, tc := range cases {
		f := &fake{reply: tc.reply, delay: tc.delay}
		url, hc := f.remote(t)
		c := newClient(t, &Options{BaseURL: url, APIKey: testKey, HTTP: hc, Timeout: 500 * time.Millisecond})
		got := llm.Explain(context.Background(), c, request(), nil)
		if got.AIGenerated || !strings.Contains(got.Note, tc.note) || !strings.Contains(got.Summary, "DARB-PATH-001") {
			t.Errorf("%s: %+v", tc.name, got)
		}
		if strings.Contains(got.Note+got.Summary+got.Attack+got.Fix, testKey) {
			t.Errorf("%s: the key is in the explanation", tc.name)
		}
	}
}

// 429 and 5xx are retried (after the server's Retry-After); 401 is not.
func TestRetries(t *testing.T) {
	f := &fake{reply: func(n int32, _ map[string]any) (int, string) {
		switch n {
		case 1:
			return http.StatusTooManyRequests, `{"error":{"message":"slow down"}}`
		case 2:
			return http.StatusBadGateway, ""
		}
		return http.StatusOK, completion(good)
	}}
	c := newClient(t, &Options{BaseURL: f.local(t).URL, MaxRetries: 2, Timeout: 30 * time.Second})
	if got := llm.Explain(t.Context(), c, request(), nil); !got.AIGenerated || f.calls.Load() != 3 {
		t.Fatalf("%d calls, %+v", f.calls.Load(), got)
	}
	denied := &fake{reply: func(int32, map[string]any) (int, string) { return http.StatusUnauthorized, "" }}
	c = newClient(t, &Options{BaseURL: denied.local(t).URL, MaxRetries: 2})
	if got := llm.Explain(t.Context(), c, request(), nil); got.AIGenerated || denied.calls.Load() != 1 {
		t.Fatalf("401 retried: %d calls", denied.calls.Load())
	}
}

// A redirect to another host is refused: that host receives nothing, so
// neither the Authorization header nor the evidence.
func TestRedirectIsRefused(t *testing.T) {
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var reached atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
		t.Cleanup(other.Close)
		f := &fake{}
		front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.calls.Add(1)
			http.Redirect(w, r, other.URL+"/v1/chat/completions", code)
		}))
		t.Cleanup(front.Close)
		hc := front.Client()
		base, isTransport := hc.Transport.(*http.Transport)
		if !isTransport {
			t.Fatal("the test client has no *http.Transport")
		}
		tr := base.Clone()
		addr := front.Listener.Addr().String()
		tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
			if strings.HasPrefix(a, "example.com:") {
				a = addr
			}
			return (&net.Dialer{}).DialContext(ctx, network, a)
		}
		hc.Transport = tr
		c := newClient(t, &Options{BaseURL: "https://example.com/v1", APIKey: testKey, HTTP: hc, MaxRetries: 2})
		got := llm.Explain(t.Context(), c, request(), nil)
		if got.AIGenerated || !strings.Contains(got.Note, "redirect") || reached.Load() != 0 || f.calls.Load() != 1 {
			t.Errorf("%d: target reached %d, front asked %d: %+v", code, reached.Load(), f.calls.Load(), got)
		}
	}
}

// --llm-lang ar reaches the system message, in both response formats.
func TestArabicRequest(t *testing.T) {
	f := &fake{reply: func(n int32, _ map[string]any) (int, string) {
		if n == 1 {
			return http.StatusBadRequest, `{"error":{"message":"json_schema unsupported"}}`
		}
		return http.StatusOK, completion(`{"summary":"يستطيع arn-0001 قراءة البيانات.","attack":"","fix":""}`)
	}}
	c := newClient(t, &Options{BaseURL: f.local(t).URL})
	req := request()
	req.Language = llm.LangArabic
	if got := llm.Explain(t.Context(), c, req, nil); !got.AIGenerated || !strings.Contains(got.Summary, "يستطيع") {
		t.Fatalf("%+v", got)
	}
	for i, b := range f.bodies {
		if !strings.Contains(b, "in Arabic") || strings.Contains(b, "in English") {
			t.Errorf("request %d does not ask for Arabic", i+1)
		}
	}
}
