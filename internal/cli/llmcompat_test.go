package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r3oof-900/darb/internal/app"
)

// compatKey is distinctive: every output of these tests is scanned for it.
// It is not a key of any service.
const compatKey = "sk-darb-test-" + "9e3b51d07c"

// compatServer is a local Chat Completions fake (on 127.0.0.1, so a model
// "on this machine"). echo: it answers 404 with the key in its message,
// as a careless server might.
func compatServer(t *testing.T, echo bool) (string, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var calls atomic.Int32
	var auth atomic.Value
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		auth.Store(r.Header.Get("Authorization"))
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if echo {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"type":"not_found","message":"no model for key `+compatKey+`"}}`)
			return
		}
		content := `{"summary":"The workload can read the data.","attack":"It assumes the role.","fix":"Narrow the policy."}`
		b, _ := json.Marshal(map[string]any{"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}, "finish_reason": "stop"}}})
		_, _ = w.Write(b)
	}))
	t.Cleanup(s.Close)
	return s.URL + "/v1", &calls, &auth
}

func compatEnv(vars map[string]string) *Env {
	return &Env{Getenv: func(k string) string { return vars[k] }}
}

func runCompat(t *testing.T, e *Env, args ...string) (code ExitCode, output string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = RunWith(context.Background(), args, &out, &errOut, e)
	return code, out.String() + "\n" + errOut.String()
}

// scan and explain with --llm openai-compatible, in every format and with
// debug logs: the key goes in the Authorization header and nowhere else;
// not in standard output, standard error, the logs or a report file, even
// when the server repeats it in an error.
func TestCompatKeyNeverInOutputs(t *testing.T) {
	e := compatEnv(map[string]string{"DARB_LLM_API_KEY": compatKey})
	dir := t.TempDir()
	for _, echo := range []bool{false, true} {
		url, calls, auth := compatServer(t, echo)
		llmArgs := []string{"--llm", "openai-compatible", "--llm-base-url", url, "--llm-model", "local-test-model"}
		for _, format := range app.Formats() {
			file := filepath.Join(dir, format)
			args := append(append([]string{"--log-format", "json", "--debug", "scan"}, scan01...), "--format", format, "--output", file)
			code, out := runCompat(t, e, append(args, llmArgs...)...)
			report, _ := os.ReadFile(filepath.Clean(file))
			if code != ExitFindings || len(report) == 0 {
				t.Fatalf("echo %v %s: exit %d\n%s", echo, format, code, out)
			}
			if strings.Contains(out, compatKey) || bytes.Contains(report, []byte(compatKey)) {
				t.Errorf("echo %v %s: the key is in an output", echo, format)
			}
			if !strings.Contains(out, "a model on this machine") || !strings.Contains(out, "does not leave your machine") {
				t.Errorf("echo %v %s: no destination line:\n%s", echo, format, out)
			}
		}
		if echo {
			b, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "json")))
			if !bytes.Contains(b, []byte("no model for key [key]")) {
				t.Errorf("the server's message is not in the note: %s", b)
			}
		} else {
			b, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "json")))
			if !bytes.Contains(b, []byte(`"model": "local-test-model"`)) || !bytes.Contains(b, []byte("The workload can read the data.")) {
				t.Errorf("not explained by the provider: %.400s", b)
			}
		}
		if calls.Load() == 0 || auth.Load() != "Bearer "+compatKey {
			t.Errorf("echo %v: %d calls, Authorization %v", echo, calls.Load(), auth.Load() != nil)
		}
		fp := firstFingerprint(t, filepath.Join(dir, "json"))
		for _, format := range []string{"console", "json"} {
			args := append(append([]string{"explain"}, scan01...), "--format", format)
			code, out := runCompat(t, e, append(append(args, llmArgs...), fp)...)
			if code != ExitOK || strings.Contains(out, compatKey) {
				t.Errorf("explain echo %v %s: exit %d, key printed %v", echo, format, code, strings.Contains(out, compatKey))
			}
		}
	}
}

func firstFingerprint(t *testing.T, report string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(report))
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Findings []struct {
			Fingerprint string `json:"fingerprint"`
			Resource    string `json:"resource"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if f.Resource == "" {
			return f.Fingerprint
		}
	}
	t.Fatal("no path finding")
	return ""
}

// A model on this machine needs no key, and none is sent.
func TestCompatLocalWithoutKey(t *testing.T) {
	url, calls, auth := compatServer(t, false)
	args := append(append([]string{"scan"}, scan01...), "--format", "json", "--llm", "openai-compatible", "--llm-base-url", url, "--llm-model", "m")
	code, out := runCompat(t, compatEnv(nil), args...)
	if code != ExitFindings || calls.Load() == 0 || auth.Load() != "" || !strings.Contains(out, "no key") {
		t.Fatalf("exit %d, %d calls, Authorization %q\n%.300s", code, calls.Load(), auth.Load(), out)
	}
}

// Usage errors come before any scan and never repeat a key: one given as
// --llm-key-env, or written into darb.yaml.
func TestCompatUsageErrors(t *testing.T) {
	e := compatEnv(map[string]string{"DARB_LLM_API_KEY": compatKey})
	dir := t.TempDir()
	keyed := filepath.Join(dir, "keyed.yaml")
	if err := os.WriteFile(keyed, []byte("version: 1\nllm:\n  provider: openai-compatible\n  api_key: "+compatKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"key as key env": {"--llm", "openai-compatible", "--llm-base-url", "http://localhost:1/v1", "--llm-model", "m", "--llm-key-env", compatKey},
		"key in config":  {"--config", keyed, "--llm", "openai-compatible"},
		"remote http":    {"--llm", "openai-compatible", "--llm-base-url", "http://api.example.com/v1", "--llm-model", "m"},
		"no model":       {"--llm", "openai-compatible", "--llm-base-url", "https://api.example.com/v1"},
		"no --llm":       {"--llm-base-url", "https://api.example.com/v1"},
		"url with user":  {"--llm", "openai-compatible", "--llm-base-url", "https://u:" + compatKey + "@api.example.com/v1", "--llm-model", "m"},
	}
	for name, extra := range cases {
		for _, cmd := range []string{"scan", "doctor"} {
			args := []string{cmd}
			if cmd == "scan" {
				args = append(args, scan01...)
			}
			code, out := runCompat(t, e, append(args, extra...)...)
			if cmd == "doctor" && name != "no --llm" && name != "key in config" {
				// doctor reports a bad setting as a failed check.
				if code != ExitIncomplete || !strings.Contains(out, "[fail   ] LLM: ") {
					t.Errorf("doctor %s: exit %d\n%s", name, code, out)
				}
			} else if code != ExitUsage {
				t.Errorf("%s %s: exit %d\n%s", cmd, name, code, out)
			}
			if strings.Contains(out, compatKey) {
				t.Errorf("%s %s: the key is printed:\n%s", cmd, name, out)
			}
		}
	}
}

// doctor --llm says the provider, the host, the model and whether the key
// is set, never its value, and calls nothing.
func TestDoctorLLM(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "darb.yaml")
	if err := os.WriteFile(cfg, []byte("version: 1\nllm:\n  provider: openai-compatible\n  base_url: http://localhost:11434/v1\n  model: llama-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := compatEnv(map[string]string{"DARB_LLM_API_KEY": compatKey})
	code, out := runCompat(t, e, "doctor", "--config", cfg, "--llm", "openai-compatible")
	want := "[ok     ] LLM: provider openai-compatible; host localhost:11434 (on this machine: the evidence does not leave it); model llama-test; key DARB_LLM_API_KEY set (value not shown); settings from darb.yaml"
	if code != ExitOK || !strings.Contains(out, want) || strings.Contains(out, compatKey) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	code, out = runCompat(t, compatEnv(nil), "doctor", "--llm", "anthropic")
	if code != ExitIncomplete || !strings.Contains(out, "[fail   ] LLM: --llm anthropic needs the API key in ANTHROPIC_API_KEY") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// --llm-lang ar reaches the provider's system message; a bad value or one
// without --llm is a usage error.
func TestCompatLanguage(t *testing.T) {
	var body atomic.Value
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body.Store(string(b))
		content := `{"summary":"يستطيع الحمل قراءة البيانات.","attack":"","fix":""}`
		out, _ := json.Marshal(map[string]any{"choices": []map[string]any{{"message": map[string]any{"content": content}, "finish_reason": "stop"}}})
		_, _ = w.Write(out)
	}))
	t.Cleanup(s.Close)
	args := append(append([]string{"scan"}, scan01...), "--format", "json", "--llm", "openai-compatible", "--llm-base-url", s.URL+"/v1", "--llm-model", "m")
	code, out := runCompat(t, compatEnv(nil), append(args, "--llm-lang", "ar")...)
	sent, _ := body.Load().(string)
	if code != ExitFindings || !strings.Contains(sent, "in Arabic") || !strings.Contains(out, "يستطيع الحمل قراءة البيانات.") {
		t.Fatalf("exit %d; sent Arabic %v\n%.300s", code, strings.Contains(sent, "in Arabic"), out)
	}
	for _, bad := range [][]string{append(args, "--llm-lang", "fr"), append(append([]string{"scan"}, scan01...), "--llm-lang", "ar")} {
		if code, out := runCompat(t, compatEnv(nil), bad...); code != ExitUsage || !strings.Contains(out, "--llm-lang") {
			t.Errorf("%v: exit %d\n%s", bad[len(bad)-2:], code, out)
		}
	}
}
