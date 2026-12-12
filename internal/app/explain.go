package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/config"
	"github.com/r3oof-900/darb/internal/llm"
	"github.com/r3oof-900/darb/internal/llm/claude"
	"github.com/r3oof-900/darb/internal/llm/openaicompat"
	"github.com/r3oof-900/darb/internal/llm/pseudonymize"
	"github.com/r3oof-900/darb/internal/llm/target"
	"github.com/r3oof-900/darb/pkg/schema"
)

// LLMOptions are the explanation provider of scan --llm, explain and
// doctor (DESIGN.md §10), resolved by ResolveLLM. Provider "" is none:
// template text only.
type LLMOptions struct {
	Provider string
	Model    string // "" for anthropic: claude.DefaultModel
	BaseURL  string // openai-compatible only, checked
	Host     string // where the evidence goes, for messages
	Local    bool   // the host is this machine: nothing leaves it
	KeyEnv   string // the variable the key was read from
	APIKey   string // never printed or reported
	// RedactIdentifiers: --llm-redact-identifiers (or darb.yaml).
	RedactIdentifiers bool
	Language          string // the answer's: llm.LangEnglish or llm.LangArabic
	FromConfig        bool   // darb.yaml's llm section was used
}

// LLMSettings are what the command line says (empty: not given).
type LLMSettings struct {
	Provider, Model, BaseURL, KeyEnv string
	RedactIdentifiers                bool
	Language                         string // --llm-lang; "" is English
}

// llmFlagsNeedLLM: an LLM flag without --llm.
const llmFlagsNeedLLM = "--llm-model, --llm-base-url, --llm-key-env, --llm-lang and --llm-redact-identifiers need --llm"

// ExplainSettings say how a report is explained: identifiers as tokens,
// and the answer's language.
type ExplainSettings struct {
	RedactIdentifiers bool
	Language          string // "" is English
}

// Explain is how o's provider explains.
func (o *LLMOptions) Explain() ExplainSettings {
	return ExplainSettings{RedactIdentifiers: o.RedactIdentifiers, Language: o.Language}
}

// Explainer is an explanation provider.
type Explainer = llm.Explainer

// LLMProviders are the values of --llm.
func LLMProviders() []string { return target.Providers() }

// LLMLanguages are the values of --llm-lang.
func LLMLanguages() []string { return llm.Languages() }

// LLMDefaultModel is --llm anthropic's model when none is named.
const LLMDefaultModel = claude.DefaultModel

// LLMDefaultKeyVariable is the variable a provider's key is read from
// unless another is named.
func LLMDefaultKeyVariable(provider string) string { return target.DefaultKeyEnv(provider) }

// LLMKeyVariable is the default key variable of --llm anthropic.
const LLMKeyVariable = target.AnthropicKeyEnv

// LLMKeyVariables are the default key variables, by provider.
func LLMKeyVariables() []string { return []string{target.AnthropicKeyEnv, target.CompatibleKeyEnv} }

// ResolveLLM merges the command line with darb.yaml's llm section (the
// command line wins; the section applies only when --llm names its
// provider) and checks the result. The key is read from the environment,
// from the variable named by --llm-key-env, key_env or the provider's
// default. No error repeats a URL, a variable name or a key.
func ResolveLLM(s *LLMSettings, cfg *config.LLM, getenv func(string) string) (LLMOptions, error) {
	if s.Provider == "" {
		if s.Model != "" || s.BaseURL != "" || s.KeyEnv != "" || s.RedactIdentifiers || s.Language != "" {
			return LLMOptions{}, errors.New(llmFlagsNeedLLM)
		}
		return LLMOptions{}, nil
	}
	if !slices.Contains(target.Providers(), s.Provider) {
		return LLMOptions{}, fmt.Errorf("unknown --llm provider %q (known: %s)", s.Provider, strings.Join(target.Providers(), ", "))
	}
	if s.Language != "" && !slices.Contains(llm.Languages(), s.Language) {
		return LLMOptions{}, fmt.Errorf("--llm-lang must be %s, got %q", strings.Join(llm.Languages(), " or "), s.Language)
	}
	o := LLMOptions{
		Provider: s.Provider, Model: s.Model, BaseURL: s.BaseURL, KeyEnv: s.KeyEnv,
		RedactIdentifiers: s.RedactIdentifiers, Language: cmp.Or(s.Language, llm.LangEnglish),
	}
	if err := o.merge(cfg); err != nil {
		return LLMOptions{}, err
	}
	o.KeyEnv = cmp.Or(o.KeyEnv, target.DefaultKeyEnv(o.Provider))
	if err := target.CheckKeyEnv(o.KeyEnv); err != nil {
		return LLMOptions{}, fmt.Errorf("--llm-key-env: %w", err)
	}
	o.APIKey = getenv(o.KeyEnv)
	check := o.anthropic
	if o.Provider == target.OpenAICompatible {
		check = o.compatible
	}
	if err := check(); err != nil {
		return LLMOptions{}, err
	}
	return o, nil
}

// merge fills what the command line left empty from darb.yaml's llm
// section, which must be for the same provider.
func (o *LLMOptions) merge(cfg *config.LLM) error {
	if cfg == nil || cfg.Provider == "" {
		return nil
	}
	if cfg.Provider != o.Provider {
		return fmt.Errorf("--llm %s, but darb.yaml's llm section is for %s", o.Provider, cfg.Provider)
	}
	o.FromConfig = true
	o.Model = cmp.Or(o.Model, cfg.Model)
	o.BaseURL = cmp.Or(o.BaseURL, cfg.BaseURL)
	o.KeyEnv = cmp.Or(o.KeyEnv, cfg.KeyEnv)
	o.RedactIdentifiers = o.RedactIdentifiers || cfg.RedactIdentifiers
	return nil
}

func (o *LLMOptions) anthropic() error {
	if o.BaseURL != "" {
		return errors.New("--llm-base-url is for --llm openai-compatible; anthropic's address is fixed")
	}
	o.Host = "api.anthropic.com"
	if o.APIKey == "" {
		return fmt.Errorf("--llm anthropic needs the API key in %s", o.KeyEnv)
	}
	return nil
}

func (o *LLMOptions) compatible() error {
	if o.BaseURL == "" || o.Model == "" {
		return errors.New("--llm openai-compatible needs --llm-base-url and --llm-model (or llm.base_url and llm.model in darb.yaml); there is no default")
	}
	ep, err := target.ParseURL(o.BaseURL)
	if err != nil {
		return fmt.Errorf("--llm-base-url: %w", err)
	}
	o.BaseURL, o.Host, o.Local = ep.URL, ep.Host, ep.Local
	if o.APIKey == "" && !o.Local {
		return fmt.Errorf("--llm openai-compatible needs the API key in %s for a model that is not on this machine", o.KeyEnv)
	}
	return nil
}

// Destination says where the evidence goes, without the key.
func (o *LLMOptions) Destination() string {
	if o.Provider == "" {
		return "no LLM provider: template text only, nothing is sent"
	}
	model := cmp.Or(o.Model, claude.DefaultModel)
	key := "key from " + o.KeyEnv
	if o.APIKey == "" {
		key = "no key"
	}
	if o.Local {
		return fmt.Sprintf("--llm %s: redacted evidence goes to %s, a model on this machine (model %s, %s): it does not leave your machine", o.Provider, o.Host, model, key)
	}
	return fmt.Sprintf("--llm %s: redacted evidence goes to %s (model %s, %s)", o.Provider, o.Host, model, key)
}

// NewExplainer makes the provider o names (nil, nil: none).
func NewExplainer(o *LLMOptions) (Explainer, error) {
	switch o.Provider {
	case "":
		return nil, nil
	case target.Anthropic:
		if o.APIKey == "" {
			return nil, fmt.Errorf("--llm anthropic needs the API key in %s", cmp.Or(o.KeyEnv, target.AnthropicKeyEnv))
		}
		c, err := claude.New(&claude.Options{APIKey: o.APIKey, Model: o.Model})
		if err != nil {
			return nil, err
		}
		return c, nil
	case target.OpenAICompatible:
		c, err := openaicompat.New(&openaicompat.Options{BaseURL: o.BaseURL, Model: o.Model, APIKey: o.APIKey})
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return nil, fmt.Errorf("unknown --llm provider %q (known: %s)", o.Provider, strings.Join(LLMProviders(), ", "))
}

// isPath: a finding with an attack path (not a misconfiguration).
func isPath(f *schema.Finding) bool { return f.Resource == "" }

// ExplainReport explains every attack-path finding of r and writes the
// executive summary, with one pseudonym mapping for the whole report when
// redactIDs. p nil: template text, with a note. A misconfiguration is
// explained by its rule's rationale (darb rules show), not by a provider.
func ExplainReport(ctx context.Context, r *schema.Report, p Explainer, s ExplainSettings) {
	m := mapping(s.RedactIdentifiers)
	all := make([]llm.Evidence, 0, len(r.Findings))
	for i := range r.Findings {
		f := &r.Findings[i]
		e := llm.EvidenceOf(f)
		all = append(all, e)
		if isPath(f) {
			f.Explanation = explanationOf(new(llm.Explain(ctx, p, llm.ExplainRequest{Kind: llm.KindFinding, Findings: []llm.Evidence{e}, Language: s.Language, RuleTitles: RuleTitles(s.Language)}, m)))
		}
	}
	r.ExecutiveSummary = explanationOf(new(llm.Explain(ctx, p, llm.ExplainRequest{Kind: llm.KindSummary, Findings: all, Language: s.Language}, m)))
}

// ExplainFinding explains the finding of r with a fingerprint (or a unique
// prefix of one), of any kind, and returns it.
func ExplainFinding(ctx context.Context, r *schema.Report, fp string, p Explainer, s ExplainSettings) (*schema.Finding, error) {
	var found *schema.Finding
	for i := range r.Findings {
		if strings.HasPrefix(r.Findings[i].Fingerprint, fp) {
			if found != nil {
				return nil, fmt.Errorf("fingerprint prefix %q matches more than one finding", fp)
			}
			found = &r.Findings[i]
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no finding has fingerprint %q", fp)
	}
	req := llm.ExplainRequest{Kind: llm.KindFinding, Findings: []llm.Evidence{llm.EvidenceOf(found)}, Language: s.Language, RuleTitles: RuleTitles(s.Language)}
	found.Explanation = explanationOf(new(llm.Explain(ctx, p, req, mapping(s.RedactIdentifiers))))
	return found, nil
}

func mapping(redactIDs bool) *pseudonymize.Mapping {
	if redactIDs {
		return pseudonymize.New()
	}
	return nil
}

func explanationOf(e *llm.Explanation) *schema.Explanation {
	return &schema.Explanation{Summary: e.Summary, Attack: e.Attack, Fix: e.Fix, AIGenerated: e.AIGenerated, Model: e.Model, Note: e.Note}
}
