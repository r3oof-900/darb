package app

import (
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/config"
)

const llmTestKey = "sk-darb-test-77aa01"

func env(vars map[string]string) func(string) string { return func(k string) string { return vars[k] } }

func TestResolveLLM(t *testing.T) {
	vars := env(map[string]string{"ANTHROPIC_API_KEY": llmTestKey, "DARB_LLM_API_KEY": llmTestKey, "OTHER_KEY": llmTestKey})
	cases := []struct {
		name string
		s    LLMSettings
		cfg  *config.LLM
		want LLMOptions
	}{
		{"off", LLMSettings{}, nil, LLMOptions{}},
		{
			"anthropic",
			LLMSettings{Provider: "anthropic"},
			nil,
			LLMOptions{Provider: "anthropic", Host: "api.anthropic.com", KeyEnv: "ANTHROPIC_API_KEY", APIKey: llmTestKey},
		},
		{
			"hosted",
			LLMSettings{Provider: "openai-compatible", BaseURL: "https://api.example.com/v1/", Model: "m"},
			nil,
			LLMOptions{Provider: "openai-compatible", Model: "m", BaseURL: "https://api.example.com/v1", Host: "api.example.com", KeyEnv: "DARB_LLM_API_KEY", APIKey: llmTestKey},
		},
		{
			"local from config",
			LLMSettings{Provider: "openai-compatible", Model: "flag-model"},
			&config.LLM{Provider: "openai-compatible", Model: "cfg-model", BaseURL: "http://localhost:11434/v1", KeyEnv: "NOT_SET", RedactIdentifiers: true},
			LLMOptions{Provider: "openai-compatible", Model: "flag-model", BaseURL: "http://localhost:11434/v1", Host: "localhost:11434", Local: true, KeyEnv: "NOT_SET", RedactIdentifiers: true, FromConfig: true},
		},
		{
			"key env flag",
			LLMSettings{Provider: "anthropic", KeyEnv: "OTHER_KEY"},
			nil,
			LLMOptions{Provider: "anthropic", Host: "api.anthropic.com", KeyEnv: "OTHER_KEY", APIKey: llmTestKey},
		},
	}
	cases = append(cases, struct {
		name string
		s    LLMSettings
		cfg  *config.LLM
		want LLMOptions
	}{
		"arabic",
		LLMSettings{Provider: "anthropic", Language: "ar"},
		nil,
		LLMOptions{Provider: "anthropic", Host: "api.anthropic.com", KeyEnv: "ANTHROPIC_API_KEY", APIKey: llmTestKey, Language: "ar"},
	})
	for _, tc := range cases {
		if tc.want.Provider != "" && tc.want.Language == "" {
			tc.want.Language = "en" // the default
		}
		got, err := ResolveLLM(&tc.s, tc.cfg, vars)
		if err != nil || got != tc.want {
			t.Errorf("%s: %+v %v", tc.name, got, err)
		}
	}
}

func TestResolveLLMRejects(t *testing.T) {
	none := env(nil)
	key := env(map[string]string{"DARB_LLM_API_KEY": llmTestKey, "ANTHROPIC_API_KEY": llmTestKey})
	cases := []struct {
		name   string
		s      LLMSettings
		cfg    *config.LLM
		getenv func(string) string
		want   string
	}{
		{"flags without --llm", LLMSettings{Model: "m"}, nil, none, "need --llm"},
		{"unknown", LLMSettings{Provider: "openai"}, nil, none, "unknown --llm provider"},
		{"lang without --llm", LLMSettings{Language: "ar"}, nil, none, "need --llm"},
		{"unknown lang", LLMSettings{Provider: "anthropic", Language: "fr"}, nil, key, "--llm-lang must be en or ar"},
		{"lang without --llm", LLMSettings{Language: "ar"}, nil, none, "need --llm"},
		{"unknown lang", LLMSettings{Provider: "anthropic", Language: "fr"}, nil, key, "--llm-lang must be en or ar"},
		{"anthropic no key", LLMSettings{Provider: "anthropic"}, nil, none, "needs the API key in ANTHROPIC_API_KEY"},
		{"anthropic base url", LLMSettings{Provider: "anthropic", BaseURL: "https://x.example"}, nil, key, "anthropic's address is fixed"},
		{"no model", LLMSettings{Provider: "openai-compatible", BaseURL: "https://x.example/v1"}, nil, key, "needs --llm-base-url and --llm-model"},
		{"no url", LLMSettings{Provider: "openai-compatible", Model: "m"}, nil, key, "needs --llm-base-url and --llm-model"},
		{"remote no key", LLMSettings{Provider: "openai-compatible", Model: "m", BaseURL: "https://x.example/v1"}, nil, none, "not on this machine"},
		{"remote http", LLMSettings{Provider: "openai-compatible", Model: "m", BaseURL: "http://x.example/v1"}, nil, key, "must use https"},
		{"key as key env", LLMSettings{Provider: "anthropic", KeyEnv: llmTestKey}, nil, key, "not the key itself"},
		{"aws key env", LLMSettings{Provider: "anthropic", KeyEnv: "AWS_SECRET_ACCESS_KEY"}, nil, key, "not be an AWS variable"},
		{"config for another", LLMSettings{Provider: "anthropic"}, &config.LLM{Provider: "openai-compatible"}, key, "llm section is for openai-compatible"},
	}
	for _, tc := range cases {
		_, err := ResolveLLM(&tc.s, tc.cfg, tc.getenv)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), llmTestKey) {
			t.Errorf("%s: the key is in the error", tc.name)
		}
	}
}

func TestDestination(t *testing.T) {
	local := LLMOptions{Provider: "openai-compatible", Model: "m", Host: "localhost:11434", Local: true, KeyEnv: "DARB_LLM_API_KEY"}
	if d := local.Destination(); !strings.Contains(d, "does not leave your machine") || !strings.Contains(d, "no key") {
		t.Error(d)
	}
	hosted := LLMOptions{Provider: "anthropic", Host: "api.anthropic.com", KeyEnv: "ANTHROPIC_API_KEY", APIKey: llmTestKey}
	if d := hosted.Destination(); strings.Contains(d, llmTestKey) || strings.Contains(d, "leave") || !strings.Contains(d, "claude-opus-5-5") || !strings.Contains(d, "key from ANTHROPIC_API_KEY") {
		t.Error(d)
	}
}
