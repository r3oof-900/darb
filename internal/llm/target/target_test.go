package target

import (
	"strings"
	"testing"
)

func TestParseURL(t *testing.T) {
	good := []struct {
		in, url, host string
		local         bool
	}{
		{"https://api.example.com/v1/", "https://api.example.com/v1", "api.example.com", false},
		{"http://localhost:11434/v1", "http://localhost:11434/v1", "localhost:11434", true},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", "127.0.0.1:8080", true},
		{"http://[::1]:1234/v1", "http://[::1]:1234/v1", "[::1]:1234", true},
		{"https://LOCALHOST/v1", "https://LOCALHOST/v1", "LOCALHOST", true},
	}
	for _, g := range good {
		e, err := ParseURL(g.in)
		if err != nil || e.URL != g.url || e.Host != g.host || e.Local != g.local {
			t.Errorf("%s: %+v %v", g.in, e, err)
		}
	}
	bad := map[string]string{
		"":                                "empty",
		"api.example.com/v1":              "https://",
		"ftp://api.example.com":           "https://",
		"http://api.example.com/v1":       "must use https",
		"http://127.0.0.2/v1":             "must use https",
		"http://localhost.example.com/v1": "must use https",
		"http://0.0.0.0:11434":            "must use https",
		"https://user:sk-darb-test-zz@h.example/v1": "user or a password",
		"https://h.example/v1?key=sk-darb-test-zz":  "query",
		"https:///v1": "no host",
	}
	for in, want := range bad {
		_, err := ParseURL(in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
			continue
		}
		if strings.Contains(err.Error(), "sk-darb-test") || (in != "" && strings.Contains(err.Error(), in)) {
			t.Errorf("%q: the error repeats the address: %v", in, err)
		}
	}
}

func TestCheckKeyEnv(t *testing.T) {
	for _, ok := range []string{"DARB_LLM_API_KEY", "ANTHROPIC_API_KEY", "my_key_2"} {
		if err := CheckKeyEnv(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "sk-darb-test-0123456789", "A B", "1KEY", "AWS_SECRET_ACCESS_KEY", "aws_session_token"} {
		err := CheckKeyEnv(bad)
		if err == nil {
			t.Errorf("%q accepted", bad)
			continue
		}
		if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("%q: the error repeats the name: %v", bad, err)
		}
	}
}

func TestDefaultKeyEnv(t *testing.T) {
	if DefaultKeyEnv(Anthropic) != "ANTHROPIC_API_KEY" || DefaultKeyEnv(OpenAICompatible) != "DARB_LLM_API_KEY" {
		t.Fatal("default key variables")
	}
}
