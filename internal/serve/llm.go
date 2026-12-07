package serve

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/r3oof-900/darb/internal/llm"
	"github.com/r3oof-900/darb/internal/llm/pseudonymize"
	"github.com/r3oof-900/darb/internal/llm/target"
)

// The AI explanation of darb serve (Phase 9.3, docs/API.md). Off until the
// page's settings name a provider that is ready. The key the page sends is
// kept in this process's memory only: never written, never logged, never
// returned (the page sees its last four characters). A key found in the
// environment at start is used the same way. Before a request leaves, the
// page shows it whole (after redaction and tokens), its host, and whether
// the host is this machine; the server sends it only with the consent of
// this session for that provider and host, given once and asked again when
// either changes. The explanation is shown beside the engine's results and
// changes none of them: no scan, export or fix reads it.

// LLM configures the AI explanation (Options.LLM).
type LLM struct {
	// New makes a provider for settings and a key; nil: the feature is off.
	New func(s *LLMSettings, key string) (llm.Explainer, error)
	// EnvKeys: the keys found in the environment at start, by provider.
	EnvKeys map[string]EnvKey
	// DefaultModel: anthropic's model when none is set.
	DefaultModel string
}

// EnvKey is a key read from an environment variable at start.
type EnvKey struct {
	Name, Value string
}

// LLMSettings are the page's settings of the AI explanation.
type LLMSettings struct {
	Provider          string `json:"provider"`
	BaseURL           string `json:"base_url"`
	Model             string `json:"model"`
	RedactIdentifiers bool   `json:"redact_identifiers"`
}

// Why the AI explanation cannot run, or what went wrong (the "code" of an
// error; the page words each, web/js/i18n.js llmCode_*).
const (
	LLMOff             = "llm_off"
	LLMNotReady        = "llm_not_ready"
	LLMBadSettings     = "llm_bad_settings"
	LLMBadKey          = "llm_bad_key"
	LLMConsentRequired = "llm_consent_required"
	LLMChanged         = "llm_settings_changed"
	LLMNoPreview       = "llm_no_preview"
	LLMNoFinding       = "llm_no_finding"
)

// The previews kept: at most llmPreviewMax, each for llmPreviewTTL, sent
// at most once.
const (
	llmPreviewMax = 20
	llmPreviewTTL = 10 * time.Minute
	// llmTestTimeout bounds "Test connection".
	llmTestTimeout = 30 * time.Second
	// llmWriteWait: how long an explanation's answer may take to write.
	llmWriteWait = 3 * time.Minute
	maxModel     = 200
	maxKey       = 4096
)

// Key sources.
const (
	keyFromPage = "page"
	keyFromEnv  = "env"
)

type llmState struct {
	mu       sync.Mutex
	conf     LLM
	settings LLMSettings
	// key: the page's key, for dest keyFor only (a change of provider or
	// host forgets it, so a key never goes to a host it was not given for).
	key, keyFor string
	// consent: by session (its cookie), the destinations it agreed to.
	consent  map[string]map[string]bool
	previews []*llmPreview
}

type llmPreview struct {
	id, session, dest   string
	original, prepared  llm.ExplainRequest
	mapping             *pseudonymize.Mapping
	expires             time.Time
	model, payload      string
	provider, host      string
	local               bool
	redactedIdentifiers bool
}

func newLLMState(c LLM) *llmState {
	env := map[string]EnvKey{}
	for k, v := range c.EnvKeys {
		env[k] = v
	}
	c.EnvKeys = env
	return &llmState{
		conf:     c,
		settings: LLMSettings{Provider: target.Anthropic, RedactIdentifiers: true},
		consent:  map[string]map[string]bool{},
	}
}

// destination: where the settings send a request; ok false while they are
// incomplete (no URL for openai-compatible).
type destination struct {
	provider, host string
	local          bool
}

func (d destination) key() string { return d.provider + "|" + d.host }

func destOf(s *LLMSettings) (destination, bool) {
	if s.Provider == target.Anthropic {
		return destination{provider: s.Provider, host: "api.anthropic.com"}, true
	}
	ep, err := target.ParseURL(s.BaseURL)
	if err != nil {
		return destination{provider: s.Provider}, false
	}
	return destination{provider: s.Provider, host: ep.Host, local: ep.Local}, true
}

// apiKey: the key for the current destination and where it came from.
// Must hold mu.
func (l *llmState) apiKey(d destination) (key, source string) {
	if l.key != "" && l.keyFor == d.key() {
		return l.key, keyFromPage
	}
	if e, ok := l.conf.EnvKeys[d.provider]; ok && e.Value != "" {
		return e.Value, keyFromEnv
	}
	return "", ""
}

// notReady: why the current settings cannot explain ("" when they can).
// Must hold mu.
func (l *llmState) notReady() string {
	if l.conf.New == nil {
		return LLMOff
	}
	d, ok := destOf(&l.settings)
	if !ok || (l.settings.Provider == target.OpenAICompatible && l.settings.Model == "") {
		return LLMNotReady
	}
	if key, _ := l.apiKey(d); key == "" && !d.local {
		return LLMNotReady
	}
	return ""
}

// llmBody is GET /api/v1/llm: the settings, where they send, whether they
// can explain, and the key's state (never the key).
type llmBody struct {
	Available bool        `json:"available"`
	Settings  LLMSettings `json:"settings"`
	Providers []string    `json:"providers"`
	// DefaultModel: anthropic's model when none is set.
	DefaultModel string  `json:"default_model"`
	Host         string  `json:"host"`
	Local        bool    `json:"local"`
	Ready        bool    `json:"ready"`
	NotReady     string  `json:"not_ready,omitempty"`
	Key          keyBody `json:"key"`
}

type keyBody struct {
	Set bool `json:"set"`
	// Last4: the key's last four characters (empty for a key shorter
	// than 12).
	Last4 string `json:"last4,omitempty"`
	// Source: "page" (kept in memory until darb serve stops or the page
	// forgets it) or "env" (from the variable EnvName, read at start).
	Source  string `json:"source,omitempty"`
	EnvName string `json:"env_name,omitempty"`
}

func (l *llmState) body() llmBody {
	l.mu.Lock()
	defer l.mu.Unlock()
	d, _ := destOf(&l.settings)
	b := llmBody{
		Available: l.conf.New != nil, Settings: l.settings, Providers: target.Providers(), DefaultModel: l.conf.DefaultModel,
		Host: d.host, Local: d.local,
	}
	b.NotReady = l.notReady()
	b.Ready = b.NotReady == ""
	if key, src := l.apiKey(d); key != "" {
		b.Key = keyBody{Set: true, Last4: last4(key), Source: src}
		if src == keyFromEnv {
			b.Key.EnvName = l.conf.EnvKeys[d.provider].Name
		}
	}
	return b
}

func last4(key string) string {
	r := []rune(key)
	if len(r) < 12 {
		return ""
	}
	return string(r[len(r)-4:])
}

func failCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

// decodeStrict reads a JSON body of exactly v's fields.
func decodeStrict(r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && !dec.More()
}

func (s *Server) llmStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.llm.body())
}

// llmSettings: POST /api/v1/llm/settings changes the settings. A change of
// provider or host forgets the page's key and needs consent again.
func (s *Server) llmSettings(w http.ResponseWriter, r *http.Request) {
	var in LLMSettings
	if !decodeStrict(r, &in) {
		failCode(w, http.StatusBadRequest, LLMBadSettings, `the body is {"provider": "...", "base_url": "...", "model": "...", "redact_identifiers": true}`)
		return
	}
	in.BaseURL, in.Model = strings.TrimSpace(in.BaseURL), strings.TrimSpace(in.Model)
	if msg := checkSettings(&in); msg != "" {
		failCode(w, http.StatusBadRequest, LLMBadSettings, msg)
		return
	}
	l := s.llm
	l.mu.Lock()
	old, _ := destOf(&l.settings)
	l.settings = in
	if d, _ := destOf(&in); d.key() != old.key() {
		// Another provider or host: the page's key is not for it, and every
		// consent is asked again.
		l.key, l.keyFor = "", ""
		l.consent = map[string]map[string]bool{}
	}
	l.mu.Unlock()
	writeJSON(w, http.StatusOK, l.body())
}

// checkSettings: what is wrong with s ("" when nothing). No message
// repeats the URL.
func checkSettings(s *LLMSettings) string {
	if !slices.Contains(target.Providers(), s.Provider) {
		return "provider must be " + strings.Join(target.Providers(), " or ")
	}
	if len(s.Model) > maxModel || strings.IndexFunc(s.Model, unicode.IsControl) >= 0 {
		return "the model is not a model name"
	}
	if s.Provider == target.Anthropic {
		if s.BaseURL != "" {
			return "anthropic's address is fixed: leave the API URL empty"
		}
		return ""
	}
	if s.BaseURL == "" {
		return "" // incomplete: saved, not ready
	}
	if _, err := target.ParseURL(s.BaseURL); err != nil {
		return err.Error()
	}
	return ""
}

// llmKey: POST /api/v1/llm/key {"key": "..."} keeps the key in memory, for
// the current provider and host only. The answer never contains it.
func (s *Server) llmKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Key string `json:"key"`
	}
	if !decodeStrict(r, &in) {
		failCode(w, http.StatusBadRequest, LLMBadKey, `the body is {"key": "..."}`)
		return
	}
	key := strings.TrimSpace(in.Key)
	if key == "" || len(key) > maxKey || strings.IndexFunc(key, func(c rune) bool { return c <= ' ' || c == 0x7f }) >= 0 {
		failCode(w, http.StatusBadRequest, LLMBadKey, "the key is empty, too long, or has spaces or control characters")
		return
	}
	l := s.llm
	l.mu.Lock()
	d, _ := destOf(&l.settings)
	l.key, l.keyFor = key, d.key()
	l.mu.Unlock()
	writeJSON(w, http.StatusOK, l.body())
}

// llmForget: DELETE /api/v1/llm/key forgets the key in memory, the page's
// and the environment's (darb serve does not read the variable again).
func (s *Server) llmForget(w http.ResponseWriter, _ *http.Request) {
	l := s.llm
	l.mu.Lock()
	l.key, l.keyFor = "", ""
	d, _ := destOf(&l.settings)
	if e, ok := l.conf.EnvKeys[d.provider]; ok {
		e.Value = ""
		l.conf.EnvKeys[d.provider] = e
	}
	l.mu.Unlock()
	writeJSON(w, http.StatusOK, l.body())
}

// ready: the current destination and model; or the code of why the
// settings cannot explain.
func (l *llmState) ready() (d destination, model, why string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if why = l.notReady(); why != "" {
		return destination{}, "", why
	}
	d, _ = destOf(&l.settings)
	model = l.settings.Model
	if model == "" {
		model = l.conf.DefaultModel
	}
	return d, model, ""
}

// explainer: a provider for the current settings and its destination; or
// the code of why not.
func (l *llmState) explainer() (llm.Explainer, destination, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if why := l.notReady(); why != "" {
		return nil, destination{}, why
	}
	d, _ := destOf(&l.settings)
	key, _ := l.apiKey(d)
	set := l.settings
	p, err := l.conf.New(&set, key)
	if err != nil {
		return nil, d, LLMNotReady
	}
	return p, d, ""
}
