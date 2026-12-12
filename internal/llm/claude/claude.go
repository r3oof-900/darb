// Package claude is the Claude provider of the explanation layer
// (DESIGN.md §10): one Messages API request over net/http (no SDK), a JSON
// schema for the answer, a timeout, retries and a token cap. It is the only
// package that sends anything to an LLM, and only what llm.Prepare made of
// the report.
package claude

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/r3oof-900/darb/internal/llm"
	"github.com/r3oof-900/darb/internal/llm/llmhttp"
)

// DefaultModel is the model used unless --llm-model names another.
const DefaultModel = "claude-opus-5-5"

// The Messages API contract this client speaks (Claude API reference:
// https://platform.claude.com/docs/en/api/messages).
const (
	defaultBaseURL = "https://api.anthropic.com"
	apiVersion     = "2026-10-21"
	// fallbackBeta enables "fallbacks": "default": a policy decline is
	// re-served by a fallback model the API picks.
	fallbackBeta = "server-side-fallback-2026-07-01"
	// maxResponse bounds what is read of a reply (the token cap bounds a
	// real one far below this).
	maxResponse = 1 << 20
	userAgent   = "darb"
)

// Options configure the provider; zero values take the defaults.
type Options struct {
	APIKey     string        // required: never logged, never put in a report or an error
	Model      string        // default DefaultModel
	Timeout    time.Duration // per explanation, retries included; default 2 minutes
	MaxTokens  int64         // the answer's token cap; default 4000
	MaxRetries int           // default 2 (429, 5xx, connection errors); negative: none
	BaseURL    string        // tests only: a local fake of the API
	HTTP       *http.Client  // default: a client with the default transport; never follows a redirect
}

// Client explains with Claude.
type Client struct {
	opts Options
}

// ErrNoKey is returned when no API key is given.
var ErrNoKey = errors.New("claude: an API key is required (ANTHROPIC_API_KEY)")

// New makes a client from a copy of o.
func New(o *Options) (*Client, error) {
	opts := *o
	if opts.APIKey == "" {
		return nil, ErrNoKey
	}
	if opts.Model == "" {
		opts.Model = DefaultModel
	}
	if opts.Timeout == 0 {
		opts.Timeout = 2 * time.Minute
	}
	if opts.MaxTokens == 0 {
		opts.MaxTokens = 4000
	}
	switch {
	case opts.MaxRetries == 0:
		opts.MaxRetries = 2
	case opts.MaxRetries < 0: // no retry (tests)
		opts.MaxRetries = 0
	}
	if opts.BaseURL == "" {
		opts.BaseURL = defaultBaseURL
	}
	// A redirect is refused before the key or the body reach its target.
	opts.HTTP = llmhttp.NoRedirects(opts.HTTP)
	return &Client{opts: opts}, nil
}

// Model is the model the client asks.
func (c *Client) Model() string { return c.opts.Model }

type textBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type message struct {
	Role    string      `json:"role"`
	Content []textBlock `json:"content"`
}

type format struct {
	Type   string         `json:"type"`
	Schema map[string]any `json:"schema"`
}

type outputConfig struct {
	Format format `json:"format"`
}

type apiRequest struct {
	Model        string       `json:"model"`
	MaxTokens    int64        `json:"max_tokens"`
	System       []textBlock  `json:"system"`
	Messages     []message    `json:"messages"`
	OutputConfig outputConfig `json:"output_config"`
	Fallbacks    string       `json:"fallbacks"`
}

type apiResponse struct {
	Content    []textBlock `json:"content"`
	StopReason string      `json:"stop_reason"`
}

type apiError struct {
	Error struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

// Explain asks Claude once (with retries) within the timeout.
func (c *Client) Explain(ctx context.Context, req llm.ExplainRequest) (llm.Explanation, error) {
	user, err := llm.UserMessage(req)
	if err != nil {
		return llm.Explanation{}, err
	}
	body, err := json.Marshal(apiRequest{
		Model: c.opts.Model, MaxTokens: c.opts.MaxTokens,
		System:       []textBlock{{Type: "text", Text: llm.System(req.Language)}},
		Messages:     []message{{Role: "user", Content: []textBlock{{Type: "text", Text: user}}}},
		OutputConfig: outputConfig{Format: format{Type: "json_schema", Schema: llm.AnswerSchema()}},
		Fallbacks:    "default",
	})
	if err != nil {
		return llm.Explanation{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	resp, err := c.send(ctx, body)
	if err != nil {
		return llm.Explanation{}, fmt.Errorf("claude: %w", err)
	}
	return parse(resp)
}

// parse reads the answer: a refusal or a cut answer is an error; the text
// blocks (thinking blocks are skipped) must be the requested JSON.
func parse(resp *apiResponse) (llm.Explanation, error) {
	switch resp.StopReason {
	case "refusal":
		return llm.Explanation{}, errors.New("claude: the model declined to answer")
	case "max_tokens":
		return llm.Explanation{}, errors.New("claude: the answer was cut at the token cap")
	}
	var text strings.Builder
	for _, b := range resp.Content {
		if b.Type == "text" {
			text.WriteString(b.Text)
		}
	}
	out, err := llm.ParseAnswer(text.String())
	if err != nil {
		return llm.Explanation{}, fmt.Errorf("claude: %w", err)
	}
	return out, nil
}

// send posts the request (llmhttp.Post: retries, the reply cap, no
// redirect) and reads the message or the API's error.
func (c *Client) send(ctx context.Context, body []byte) (*apiResponse, error) {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("X-Api-Key", c.opts.APIKey)
	h.Set("Anthropic-Version", apiVersion)
	h.Set("Anthropic-Beta", fallbackBeta)
	h.Set("User-Agent", userAgent)
	reply, err := llmhttp.Post(ctx, c.opts.HTTP, strings.TrimRight(c.opts.BaseURL, "/")+"/v1/messages", h, body,
		llmhttp.Policy{MaxRetries: c.opts.MaxRetries, MaxResponse: maxResponse})
	if err != nil {
		return nil, err
	}
	if reply.Status == http.StatusOK {
		var out apiResponse
		if err := json.Unmarshal(reply.Body, &out); err != nil {
			return nil, fmt.Errorf("the reply is not a message: %w", err)
		}
		return &out, nil
	}
	var e apiError
	_ = json.Unmarshal(reply.Body, &e)
	return nil, fmt.Errorf("HTTP %d %s: %s", reply.Status, llmhttp.ServerText(e.Error.Type, c.opts.APIKey), llmhttp.ServerText(e.Error.Message, c.opts.APIKey))
}
