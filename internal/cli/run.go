package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/config"
	"github.com/r3oof-900/darb/internal/rules/catalog"
	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/internal/version"
	"github.com/r3oof-900/darb/pkg/schema"
)

const usage = `usage:
  darb scan [PATHS...] [--root DIR] [--config FILE] [--plan FILE[=TFDIR]]... [--terraform DIR]...
             [--k8s DIR[=CLUSTER]]... [--aws-snapshot DIR]... [--live-aws [AWS flags]]
             [--live-k8s CONTEXT[=CLUSTER]]... [--k8s-eks NAME]... [--kubeconfig FILE] [--insecure]
             [--format console|json|sarif|html|markdown|junit] [--output FILE] [--fail-on critical|high|medium|low|info]
             [--ignore FILE] [--baseline PREVIOUS.json] [--fixes] [--timestamps]
             [--lang en|ar] [--no-color] [--verbose]
             [--llm anthropic|openai-compatible [LLM flags]]
             LLM flags: [--llm-model M] [--llm-base-url URL] [--llm-key-env NAME] [--llm-lang en|ar]
             [--llm-redact-identifiers]
  darb collect-snapshot --out DIR [--force] [AWS flags]
             AWS flags: [--aws-profile P] [--aws-region R]... [--aws-assume-role ARN]...
             [--aws-external-id ID] [--aws-concurrency N] [--aws-call-timeout D per HTTP attempt]
             [--aws-max-attempts N] [--aws-timeout D overall]
  darb remediate [scan input flags] [--write [--allow-revoke] [--force]] FINGERPRINT
  darb explain [scan input flags] [--llm anthropic|openai-compatible [LLM flags]] FINGERPRINT
             (the API key of --llm is read from the environment only: ANTHROPIC_API_KEY,
             DARB_LLM_API_KEY, or the variable --llm-key-env names)
  darb graph [PATHS...] [scan input flags] [--format dot|json] [--output FILE]
  darb doctor [--probe-aws [--aws-profile P] [--aws-region R]] [--probe-k8s CONTEXT [--kubeconfig FILE]]
             [--config FILE] [--llm anthropic|openai-compatible [LLM flags]]
  darb rules list
  darb rules show RULE-ID
  darb serve [--snapshot DIR] [--port N] [--no-browser] [--aws-region R]... [--out DIR] [--allow-dir DIR]...
             (a local web interface on 127.0.0.1; docs/SERVE.md)
  darb version
Global flags, anywhere: --log-format text|json (logs on standard error, redacted), --debug.
Paths are relative to --root (default "."). Exit codes: 0 clean, 1 findings at or
above --fail-on, 2 usage or configuration error, 3 incomplete scan, 4 internal error.`

// Run executes the command line and returns the exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) ExitCode {
	return RunWith(ctx, args, stdout, stderr, DefaultEnv())
}

// RunWith is Run with the connections of env. A usage error (exit 2) always
// says something: if a command wrote nothing to standard error, a hint is
// written.
func RunWith(ctx context.Context, args []string, stdout, stderr io.Writer, env *Env) ExitCode {
	w := &counting{w: redacting{stderr}}
	code := dispatch(ctx, args, stdout, w, env)
	usageHint(w, code, args)
	return code
}

// usageHint writes a hint when a command exits 2 having written nothing.
func usageHint(w *counting, code ExitCode, args []string) {
	if code != ExitUsage || w.n > 0 {
		return
	}
	cmd := "darb"
	if len(args) > 0 {
		cmd += " " + args[0]
	}
	_, _ = fmt.Fprintf(w, "darb: usage error (run %s -h for the usage)\n", cmd)
}

// counting counts what is written through it.
type counting struct {
	w io.Writer
	n int
}

func (c *counting) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += n
	return n, err
}

func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer, env *Env) ExitCode {
	args, g, err := splitGlobals(args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitUsage
	}
	e := Env{}
	if env != nil {
		e = *env
	}
	e.log = newLogger(stderr, g)
	env = &e
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "scan":
		return scan(ctx, args[1:], stdout, stderr, env)
	case "collect-snapshot":
		return collectSnapshot(ctx, args[1:], stdout, stderr, env)
	case "remediate":
		return remediateCmd(ctx, args[1:], stdout, stderr, env)
	case "explain":
		return explainCmd(ctx, args[1:], stdout, stderr, env)
	case "graph":
		return graphCmd(ctx, args[1:], stdout, stderr, env)
	case "doctor":
		return doctorCmd(ctx, args[1:], stdout, stderr, env)
	case "rules":
		return rulesCmd(args[1:], stdout, stderr)
	case "serve":
		return serveCmd(ctx, args[1:], stdout, stderr, env)
	case "version":
		v := version.Get()
		_, _ = fmt.Fprintf(stdout, "darb %s (commit %s, rule catalog %s)\n", v.Version, v.Commit, catalog.Version)
		return ExitOK
	}
	_, _ = fmt.Fprintf(stderr, "darb: unknown command %q\n%s\n", args[0], usage)
	return ExitUsage
}

// list is a repeatable string flag.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

type scanFlags struct {
	root, cfg, format, output, failOn, ignore, baseline string
	terraformBin                                        string
	fixes, timestamps                                   bool
	// lang, noColor, verbose: how the report reads (--lang for html and
	// markdown; --no-color and --verbose for the console).
	lang                              string
	noColor, verbose                  bool
	llm                               llmFlags
	plans, tfDirs, k8sDirs, snapshots list
	aws                               awsFlags
	k8s                               k8sFlags
	// observe is set by darb serve's live scan (no flag sets it): it is
	// told the phases and the collections' progress, and only reports.
	observe *scanObserver
}

func parseScan(args []string, stderr io.Writer) (*scanFlags, bool) {
	f := &scanFlags{}
	fset := flag.NewFlagSet("scan", flag.ContinueOnError)
	fset.SetOutput(stderr)
	scanFlagsOn(fset, f)
	fset.BoolVar(&f.fixes, "fixes", false, "remediate every path finding: strategies, patches and both verifications in the report (slower)")
	fset.BoolVar(&f.timestamps, "timestamps", false, "state when the report was generated (otherwise two scans of the same input are identical)")
	f.llm.on(fset)
	paths, err := parseInterspersed(fset, args)
	if err != nil {
		return nil, false // flag has printed the error and the usage
	}
	if !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, f.failOn) || !slices.Contains(app.Formats(), f.format) {
		_, _ = fmt.Fprintf(stderr, "darb: invalid --fail-on %q or --format %q\n", f.failOn, f.format)
		return nil, false
	}
	if err := f.llm.check(); err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return nil, false
	}
	if !addPaths(f, paths, rootGiven(fset), stderr) {
		return nil, false
	}
	return f, true
}

// scanFlagsOn defines the input flags shared by scan and remediate.
func scanFlagsOn(fset *flag.FlagSet, f *scanFlags) {
	fset.StringVar(&f.root, "root", ".", "scan root; every input path is relative to it")
	fset.StringVar(&f.cfg, "config", "", "darb.yaml (default: darb.yaml in the root, if present)")
	fset.StringVar(&f.format, "format", "console", "output format: "+strings.Join(app.Formats(), ", "))
	fset.StringVar(&f.output, "output", "", "write the report to this file instead of standard output")
	fset.StringVar(&f.failOn, "fail-on", app.DefaultFailOn, "lowest severity that makes the exit code 1")
	fset.StringVar(&f.ignore, "ignore", "", "suppression file (default: .darb-ignore.yaml in the root, if present)")
	fset.StringVar(&f.baseline, "baseline", "", "a previous JSON report: report only new findings, and the resolved ones")
	fset.StringVar(&f.lang, "lang", "en", "language of the html and markdown reports: en or ar (right to left)")
	fset.BoolVar(&f.noColor, "no-color", false, "console: no colours (also when NO_COLOR is set, or the output is not a terminal)")
	fset.BoolVar(&f.verbose, "verbose", false, "console: every evidence line and every coverage gap")
	fset.Var(&f.plans, "plan", "Terraform plan (JSON or binary), optionally =its configuration directory")
	fset.StringVar(&f.terraformBin, "terraform-bin", "", "terraform binary that converts a binary --plan (default: terraform on PATH, never the current directory)")
	fset.Var(&f.tfDirs, "terraform", "Terraform directory scanned statically")
	fset.Var(&f.k8sDirs, "k8s", "Kubernetes manifests directory, optionally =cluster name")
	fset.Var(&f.snapshots, "aws-snapshot", "offline AWS snapshot directory (darb-snapshot/v1, written by collect-snapshot)")
	f.aws.on(fset, true)
	f.k8s.on(fset)
}

func scan(ctx context.Context, args []string, stdout, stderr io.Writer, env *Env) ExitCode {
	f, ok := parseScan(args, stderr)
	if !ok {
		return ExitUsage
	}
	rep, _, code := buildReport(ctx, f, stderr, env)
	if rep == nil {
		return code
	}
	return write(rep, f, stdout, stderr, env)
}

// buildReport runs the scan f describes and returns its report and the
// fixer of its path findings, or nil and the exit code. darb scan writes
// the report; darb serve serves both.
func buildReport(ctx context.Context, f *scanFlags, stderr io.Writer, env *Env) (*schema.Report, *fixer, ExitCode) {
	cfg, err := app.LoadConfig(f.root, f.cfg, f.cfg != "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return nil, nil, ExitUsage
	}
	var explainer app.Explainer
	var llmOpts app.LLMOptions
	if f.llm.provider != "" {
		if explainer, llmOpts, err = f.llm.explainer(env, cfg, stderr); err != nil {
			_, _ = fmt.Fprintln(stderr, "darb:", err)
			return nil, nil, ExitUsage
		}
	}
	in := inputs(f, cfg)
	f.observe.phase(serve.PhaseConnect)
	if f.aws.live {
		if in.AWSLive, err = f.aws.options(ctx, env); err != nil {
			_, _ = fmt.Fprintln(stderr, "darb:", err)
			return nil, nil, ExitUsage
		}
	}
	if in.K8sLive, err = f.k8s.clusters(ctx, env, &f.aws, stderr); err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return nil, nil, ExitUsage
	}
	in.Progress = f.observe.collected()
	f.observe.phase(serve.PhaseCollect)
	l, err := app.Load(ctx, in)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return nil, nil, loadExit(err)
	}
	logLoaded(env.logger(), f, l)
	f.observe.phase(serve.PhaseAnalyze)
	start := time.Now()
	a, err := app.Analyze(l, cfg, f.failOn)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return nil, nil, ExitInternal
	}
	logAnalysis(env.logger(), a, time.Since(start))
	t, err := triage(f)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return nil, nil, ExitUsage
	}
	app.ApplyTriage(a, t, f.failOn)
	f.observe.phase(serve.PhaseReport)
	rep := app.Report(a, cfg, f.failOn)
	if f.fixes {
		if err := app.AttachFixes(ctx, in, l, a, rep); err != nil {
			_, _ = fmt.Fprintln(stderr, "darb:", err)
			return nil, nil, ExitInternal
		}
	}
	if f.llm.provider != "" {
		app.ExplainReport(ctx, rep, explainer, llmOpts.Explain())
	}
	logReport(env.logger(), rep)
	if f.timestamps {
		rep.GeneratedAt = env.now().UTC().Format(time.RFC3339)
	}
	return rep, &fixer{in: in, l: l, a: a}, ExitOK
}

// triage reads the suppression file and the baseline report.
func triage(f *scanFlags) (*app.Triage, error) {
	sups, err := app.LoadIgnore(f.root, f.ignore)
	if err != nil {
		return nil, err
	}
	t := &app.Triage{Suppressions: sups, Now: time.Now()}
	if f.baseline != "" {
		if t.Baseline, err = app.LoadBaseline(f.root, f.baseline); err != nil {
			return nil, err
		}
		t.BaselineFile = f.baseline
	}
	return t, nil
}

func inputs(f *scanFlags, cfg *config.Config) *app.Inputs {
	in := &app.Inputs{Root: f.root, Config: cfg, Limits: app.DefaultLimits(), TerraformDirs: f.tfDirs, AWSSnapshots: f.snapshots, TerraformBin: f.terraformBin, Now: time.Now()}
	for _, p := range f.plans {
		path, dir, _ := strings.Cut(p, "=")
		in.TerraformPlans = append(in.TerraformPlans, app.PlanInput{Path: path, ConfigDir: dir})
	}
	for _, k := range f.k8sDirs {
		dir, cluster, _ := strings.Cut(k, "=") // "": resolved by app.Load
		in.K8sDirs = append(in.K8sDirs, app.K8sDir{Path: dir, Cluster: cluster})
	}
	return in
}

func write(r *schema.Report, f *scanFlags, stdout, stderr io.Writer, env *Env) ExitCode {
	w := stdout
	o := &app.WriteOptions{Lang: f.lang, Verbose: f.verbose, Width: env.columns()}
	if f.output != "" {
		out, err := app.CreateOutput(f.output)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "darb:", err)
			return ExitUsage
		}
		defer func() { _ = out.Close() }()
		w = out
	} else {
		// Colours only on a terminal, and never with NO_COLOR or --no-color.
		o.Color = !f.noColor && env.getenv("NO_COLOR") == "" && env.isTerminal(stdout)
	}
	if err := app.WriteWith(w, f.format, r, o); err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitInternal
	}
	return ExitCode(r.ExitCode)
}

func rulesCmd(args []string, stdout, stderr io.Writer) ExitCode {
	reg, err := catalog.New()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitInternal
	}
	switch {
	case len(args) == 1 && args[0] == "list":
		for _, r := range reg.Rules() {
			m := r.Meta()
			_, _ = fmt.Fprintf(stdout, "%-16s %-8s %-8s %s\n", m.ID, m.Version, m.Kind, m.Title)
		}
		return ExitOK
	case len(args) == 2 && args[0] == "show":
		r, ok := reg.Get(args[1])
		if !ok {
			_, _ = fmt.Fprintf(stderr, "darb: no rule %q\n", args[1])
			return ExitUsage
		}
		m := r.Meta()
		_, _ = fmt.Fprintf(stdout, "%s %s (%s)\n%s\n\n%s\n\nATT&CK: %s\n", m.ID, m.Version, m.Kind, m.Title, m.Rationale, strings.Join(m.Techniques, ", "))
		for _, ref := range m.References {
			_, _ = fmt.Fprintf(stdout, "  %s: %s\n", ref.Title, ref.URL)
		}
		return ExitOK
	}
	_, _ = fmt.Fprintln(stderr, usage)
	return ExitUsage
}

// unused rejects flags of the shared set that a command parses but does
// not use: they are a usage error, never silently ignored.
func unused(fs *flag.FlagSet, cmd string, stderr io.Writer, names ...string) bool {
	var set []string
	fs.Visit(func(f *flag.Flag) {
		if slices.Contains(names, f.Name) {
			set = append(set, "--"+f.Name)
		}
	})
	if len(set) > 0 {
		_, _ = fmt.Fprintf(stderr, "darb: %s does not use %s\n", cmd, strings.Join(set, ", "))
	}
	return len(set) > 0
}

// loadExit is the exit code of an input that could not be loaded: a
// configuration error or a directory that is not a complete snapshot
// bundle is a usage error (2); anything else leaves coverage incomplete (3).
func loadExit(err error) ExitCode {
	if errors.Is(err, config.ErrInvalid) || errors.Is(err, app.ErrSnapshotFormat) {
		return ExitUsage
	}
	return ExitIncomplete
}
