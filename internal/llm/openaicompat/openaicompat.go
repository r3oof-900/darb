// Package openaicompat is the provider of --llm openai-compatible: one Chat
// Completions request over net/http (no SDK) to any server that speaks
// that API, a hosted one over https or a model on this machine (Ollama,
// llama.cpp, vLLM, LM Studio) over http. It asks for the answer's JSON
// schema (response_format json_schema); a server that refuses it is asked
// once more for plain JSON (json_object), and the answer is then checked
// against the schema here. It shares the HTTP rules of llmhttp: no
// redirect, a reply cap, retries, and no key in an error.
package openaicompat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/r3oof-900/darb/internal/llm"
	"github.com/r3oof-900/darb/internal/llm/llmhttp"
	"github.com/r3oof-900/darb/internal/llm/target"
)

const (
	// maxResponse bounds what is read of a reply.
	maxResponse = 1 << 20
	userAgent   = "darb"
	schemaName  = "darb_explanation"
)

// Options configure the provider; zero values take the defaults where
// there is one. There is no default model.
type Options struct {
	BaseURL    string        // required: e.g. https://api.example.com/v1 or http://localhost:11434/v1
	Model      string        // required
	APIKey     string        // required unless the host is local; never logged, never in an error
	Timeout    time.Duration // per explanation, retries included; default 2 minutes
	MaxTokens  int64         // the answer's token cap; default 4000
	MaxRetries int           // default 2 (429, 5xx, connection errors); negative: none
	HTTP       *http.Client  // default: a client with the default transport; never follows a redirect
}

// Client explains with a Chat Completions server.
type Client struct {
	opts     Options
	endpoint target.Endpoint
	// plainJSON: the server refused json_schema once; ask for json_object.
	plainJSON atomic.Bool
}

// Errors of New.
var (
	ErrNoModel = errors.New("openai-compatible: a model is required (--llm-model); there is no default")
	ErrNoKey   = errors.New("openai-compatible: an API key is required for a model that is not on this machine")
)

// New makes a client from a copy of o.
func New(o *Options) (*Client, error) {
	opts := *o
	ep, err := target.ParseURL(opts.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("openai-compatible: %w", err)
	}
	if strings.TrimSpace(opts.Model) == "" {
		return nil, ErrNoModel
	}
	if opts.APIKey == "" && !ep.Local {
		return nil, ErrNoKey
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
	opts.HTTP = llmhttp.NoRedirects(opts.HTTP)
	return &Client{opts: opts, endpoint: ep}, nil
}

// Model is the model the client asks.
func (c *Client) Model() string { return c.opts.Model }

// Endpoint is where the client sends its requests.
func (c *Client) Endpoint() target.Endpoint { return c.endpoint }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type jsonSchema struct {
	Name   string         `json:"name"`
	Strict bool           `json:"strict"`
	Schema map[string]any `json:"schema"`
}

type responseFormat struct {
	Type       string      `json:"type"`
	JSONSchema *jsonSchema `json:"json_schema,omitempty"`
}

type chatRequest struct {
	Model          string         `json:"model"`
	Messages       []chatMessage  `json:"messages"`
	MaxTokens      int64          `json:"max_tokens"`
	ResponseFormat responseFormat `json:"response_format"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content *string `json:"content"`
			Refusal *string `json:"refusal"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
}

type apiError struct {
	Error struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

// plainJSONNote is the system prompt's addition when the server cannot
// hold the answer to the schema itself.
const plainJSONNote = "\nAnswer with one JSON object and nothing else: {\"summary\": string, \"attack\": string, \"fix\": string}, no other field."

// errSchemaRefused: the server answered 400 to a json_schema request.
var errSchemaRefused = errors.New("json_schema refused")

// Explain asks the server once (with retries) within the timeout.
func (c *Client) Explain(ctx context.Context, req llm.ExplainRequest) (llm.Explanation, error) {
	user, err := llm.UserMessage(req)
	if err != nil {
		return llm.Explanation{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	if !c.plainJSON.Load() {
		out, err := c.ask(ctx, user, req.Language, false)
		if !errors.Is(err, errSchemaRefused) {
			return out, err
		}
		c.plainJSON.Store(true)
	}
	return c.ask(ctx, user, req.Language, true)
}

func (c *Client) ask(ctx context.Context, user, lang string, plain bool) (llm.Explanation, error) {
	system := llm.System(lang)
	format := responseFormat{Type: "json_schema", JSONSchema: &jsonSchema{Name: schemaName, Strict: true, Schema: llm.AnswerSchema()}}
	if plain {
		system += plainJSONNote
		format = responseFormat{Type: "json_object"}
	}
	body, err := json.Marshal(chatRequest{
		Model:          c.opts.Model,
		Messages:       []chatMessage{{Role: "system", Content: system}, {Role: "user", Content: user}},
		MaxTokens:      c.opts.MaxTokens,
		ResponseFormat: format,
	})
	if err != nil {
		return llm.Explanation{}, err
	}
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", userAgent)
	if c.opts.APIKey != "" {
		h.Set("Authorization", "Bearer "+c.opts.APIKey)
	}
	reply, err := llmhttp.Post(ctx, c.opts.HTTP, c.endpoint.URL+"/chat/completions", h, body,
		llmhttp.Policy{MaxRetries: c.opts.MaxRetries, MaxResponse: maxResponse})
	if err != nil {
		return llm.Explanation{}, fmt.Errorf("openai-compatible: %w", err)
	}
	if reply.Status != http.StatusOK {
		if !plain && (reply.Status == http.StatusBadRequest || reply.Status == http.StatusUnprocessableEntity) {
			return llm.Explanation{}, errSchemaRefused
		}
		return llm.Explanation{}, fmt.Errorf("openai-compatible: %w", c.status(reply))
	}
	return parse(reply.Body)
}

// status is the error of a reply that is not 200: the status, and the
// server's message with the key removed (401 and 403 say only that the key
// was refused).
func (c *Client) status(r *llmhttp.Reply) error {
	if r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden {
		return fmt.Errorf("HTTP %d: the server refused the key (or needs one)", r.Status)
	}
	var e apiError
	_ = json.Unmarshal(r.Body, &e)
	msg := strings.TrimSpace(llmhttp.ServerText(e.Error.Type, c.opts.APIKey) + ": " + llmhttp.ServerText(e.Error.Message, c.opts.APIKey))
	if msg == ":" {
		return fmt.Errorf("HTTP %d", r.Status)
	}
	return fmt.Errorf("HTTP %d %s", r.Status, msg)
}

// parse reads the first choice: a refusal or a cut answer is an error;
// the content must be the requested JSON.
func parse(data []byte) (llm.Explanation, error) {
	var resp chatResponse
	if err := json.Unmarshal(data, &resp); err != nil || len(resp.Choices) == 0 {
		return llm.Explanation{}, errors.New("openai-compatible: the reply is not a chat completion")
	}
	ch := resp.Choices[0]
	switch {
	case ch.Message.Refusal != nil && strings.TrimSpace(*ch.Message.Refusal) != "":
		return llm.Explanation{}, errors.New("openai-compatible: the model declined to answer")
	case ch.FinishReason == "length":
		return llm.Explanation{}, errors.New("openai-compatible: the answer was cut at the token cap")
	case ch.Message.Content == nil:
		return llm.Explanation{}, errors.New("openai-compatible: the reply has no answer")
	}
	out, err := llm.ParseAnswer(*ch.Message.Content)
	if err != nil {
		return llm.Explanation{}, fmt.Errorf("openai-compatible: %w", err)
	}
	return out, nil
}
