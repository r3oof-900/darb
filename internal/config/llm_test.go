package config

import (
	"errors"
	"strings"
	"testing"
)

func TestLLMSection(t *testing.T) {
	c, err := Parse([]byte("version: 1\nllm:\n  provider: openai-compatible\n  model: m\n  base_url: http://localhost:11434/v1\n  key_env: MY_LLM_KEY\n  redact_identifiers: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := LLM{Provider: "openai-compatible", Model: "m", BaseURL: "http://localhost:11434/v1", KeyEnv: "MY_LLM_KEY", RedactIdentifiers: true}
	if c.LLM != want {
		t.Fatalf("%+v", c.LLM)
	}
	if c, err := Parse([]byte("version: 1\n")); err != nil || c.LLM != (LLM{}) {
		t.Fatalf("no section: %+v %v", c, err)
	}
}

// A key in darb.yaml is refused with its own message, its line and the
// field's name, never its value.
func TestLLMKeyInConfigIsRefused(t *testing.T) {
	const value = "sk-darb-test-0c0ffee"
	for _, field := range []string{"key", "api_key", "token", "API_KEY", "apikey", "secret"} {
		_, err := Parse([]byte("version: 1\nllm:\n  provider: anthropic\n  " + field + ": " + value + "\n"))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "darb.yaml:4: llm."+field+": do not put keys in the configuration file") {
			t.Errorf("%s: %v", field, err)
		}
		if err != nil && strings.Contains(err.Error(), value) {
			t.Errorf("%s: the value is in the error", field)
		}
	}
	// Elsewhere a field named key is just unknown.
	if _, err := Parse([]byte("version: 1\nkey: x\n")); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "do not put keys") {
		t.Errorf("top-level key: %v", err)
	}
}

func TestLLMSectionRejects(t *testing.T) {
	const secret = "sk-darb-test-0c0ffee" //nolint:gosec // G101: a test value, checked never to be printed.
	cases := map[string]string{
		"no provider":       "llm: {model: m}",
		"unknown provider":  "llm: {provider: openai}",
		"anthropic url":     "llm: {provider: anthropic, base_url: 'https://api.example.com'}",
		"http remote":       "llm: {provider: openai-compatible, base_url: 'http://api.example.com/v1'}",
		"user in url":       "llm: {provider: openai-compatible, base_url: 'https://u:" + secret + "@api.example.com/v1'}",
		"key as key_env":    "llm: {provider: openai-compatible, key_env: '" + secret + "'}",
		"aws key_env":       "llm: {provider: anthropic, key_env: AWS_SECRET_ACCESS_KEY}",
		"unknown llm field": "llm: {provider: anthropic, temperature: 1}",
	}
	for name, y := range cases {
		_, err := Parse([]byte("version: 1\n" + y + "\n"))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the secret is in the error: %v", name, err)
		}
	}
}
