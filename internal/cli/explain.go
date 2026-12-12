package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/config"
	"github.com/r3oof-900/darb/pkg/schema"
)

// llmFlags are the explanation flags of scan, explain and doctor
// (DESIGN.md §10). The API key is read from the environment only, from the
// variable --llm-key-env names: never a flag (it would be in the shell
// history and the process list), never printed.
type llmFlags struct {
	provider, model, baseURL, keyEnv, lang string
	redactIDs                              bool
}

func (l *llmFlags) on(fs *flag.FlagSet) {
	fs.StringVar(&l.provider, "llm", "", "explain findings in plain words with this LLM provider ("+strings.Join(app.LLMProviders(), ", ")+"); off by default")
	fs.StringVar(&l.model, "llm-model", "", "with --llm: the model (anthropic: default claude-opus-5-5; openai-compatible: required)")
	fs.StringVar(&l.baseURL, "llm-base-url", "", "with --llm openai-compatible: the API's base URL, e.g. https://api.example.com/v1 or http://localhost:11434/v1 (https unless the host is 127.0.0.1, localhost or ::1)")
	fs.StringVar(&l.keyEnv, "llm-key-env", "", "with --llm: the environment variable that holds the API key (default "+strings.Join(app.LLMKeyVariables(), " or ")+"); the key itself is never a flag")
	fs.StringVar(&l.lang, "llm-lang", "", "with --llm: the language of the explanation, en or ar (default en); technical names stay as they are")
	fs.BoolVar(&l.redactIDs, "llm-redact-identifiers", false, "with --llm: send account IDs, ARNs and names as tokens, put back locally")
}

func (l *llmFlags) settings() app.LLMSettings {
	return app.LLMSettings{Provider: l.provider, Model: l.model, BaseURL: l.baseURL, KeyEnv: l.keyEnv, RedactIdentifiers: l.redactIDs, Language: l.lang}
}

// check: the other flags need --llm, and --llm a known provider (the rest
// is checked once darb.yaml is read).
func (l *llmFlags) check() error {
	if l.provider == "" && (l.model != "" || l.baseURL != "" || l.keyEnv != "" || l.lang != "" || l.redactIDs) {
		return errors.New("--llm-model, --llm-base-url, --llm-key-env, --llm-lang and --llm-redact-identifiers need --llm")
	}
	if l.lang != "" && !slices.Contains(app.LLMLanguages(), l.lang) {
		return fmt.Errorf("--llm-lang must be %s, got %q", strings.Join(app.LLMLanguages(), " or "), l.lang)
	}
	if l.provider != "" && !slices.Contains(app.LLMProviders(), l.provider) {
		return fmt.Errorf("unknown --llm provider %q (known: %s)", l.provider, strings.Join(app.LLMProviders(), ", "))
	}
	return nil
}

// explainer makes the provider of the flags and darb.yaml's llm section,
// and says on stderr where the evidence will go.
func (l *llmFlags) explainer(env *Env, cfg *config.Config, stderr io.Writer) (app.Explainer, app.LLMOptions, error) {
	var section *config.LLM
	if cfg != nil {
		section = &cfg.LLM
	}
	s := l.settings()
	o, err := app.ResolveLLM(&s, section, env.getenv)
	if err != nil {
		return nil, app.LLMOptions{}, err
	}
	p, err := env.explainer(&o)
	if err == nil && o.Provider != "" {
		_, _ = fmt.Fprintln(stderr, "darb:", o.Destination())
	}
	return p, o, err
}

// explainCmd: `darb explain [scan input flags] [--llm P [--llm-model M]
// [--llm-redact-identifiers]] FINGERPRINT` prints one finding in plain
// words. Without --llm it prints the template text. It runs on files and
// snapshots, like remediate. Exit codes: 0 explained (by the provider or,
// when it failed, by the template, with a note); 2 usage; 3 incomplete
// input; 4 internal.
func explainCmd(ctx context.Context, args []string, stdout, stderr io.Writer, env *Env) ExitCode {
	f := &scanFlags{}
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scanFlagsOn(fs, f)
	f.llm.on(fs)
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		if err == nil {
			_, _ = fmt.Fprintln(stderr, "darb: explain needs exactly one finding fingerprint (or a unique prefix of one)")
		}
		return ExitUsage
	}
	if unused(fs, "explain", stderr, "output", "ignore", "baseline", "lang", "no-color", "verbose") {
		return ExitUsage
	}
	if !slices.Contains([]string{"console", "json"}, f.format) || f.aws.live || f.k8s.any() {
		_, _ = fmt.Fprintln(stderr, "darb: explain prints console or json, and reads files and snapshots (collect-snapshot first for live data)")
		return ExitUsage
	}
	cfg, err := app.LoadConfig(f.root, f.cfg, f.cfg != "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitUsage
	}
	p, opts, err := f.llm.explainer(env, cfg, stderr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitUsage
	}
	a, cfg, code := analyzeInputs(ctx, f, env, stderr, false)
	if a == nil {
		return code
	}
	found, err := app.ExplainFinding(ctx, app.Report(a, cfg, f.failOn), fs.Arg(0), p, opts.Explain())
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitUsage
	}
	if f.format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(found.Explanation); err != nil {
			return ExitInternal
		}
		return ExitOK
	}
	printExplanation(stdout, found)
	return ExitOK
}

func printExplanation(w io.Writer, f *schema.Finding) {
	e := f.Explanation
	_, _ = fmt.Fprintf(w, "[%s %d] %s  %s\nfingerprint %s\n\n%s\n\n%s\n", strings.ToUpper(f.Severity), f.Score, f.Rule, f.Title, f.Fingerprint, e.Label(), e.Summary)
	if e.Attack != "" {
		_, _ = fmt.Fprintf(w, "\nThe attack: %s\n", e.Attack)
	}
	if e.Fix != "" {
		_, _ = fmt.Fprintf(w, "\nThe fix: %s\n", e.Fix)
	}
}
