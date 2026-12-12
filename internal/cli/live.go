package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/r3oof-900/darb/internal/app"
)

// Env holds what the commands connect to. Run uses the real AWS SDK; tests
// pass fakes, so no test reaches a cloud API.
type Env struct {
	AWS app.AWSConnector
	K8s app.K8sConnector
	// AWSKeys connects with keys typed into darb serve's page; nil:
	// app.ConnectAWSKeys.
	AWSKeys app.AWSKeyConnector
	// Now is the clock of --timestamps (tests fix it); nil: the wall clock.
	Now func() time.Time
	// Getenv reads the environment (the LLM API key); nil: os.Getenv.
	Getenv func(string) string
	// Explainer makes the --llm provider (tests pass a fake); nil:
	// app.NewExplainer.
	Explainer func(*app.LLMOptions) (app.Explainer, error)
	// Exists says whether a file exists (darb doctor); nil: os.Stat.
	Exists func(string) bool
	// Terminal says whether w is a terminal (colours); nil: an *os.File
	// that term.IsTerminal says is one.
	Terminal func(w io.Writer) bool
	// NewLinks is what darb serve reads Enter from, to print a new link:
	// standard input when it is an interactive terminal (DefaultEnv);
	// nil: no new links.
	NewLinks io.Reader

	log *slog.Logger // set by RunWith from --log-format and --debug
}

// logger is the command's logger (a discarding one outside RunWith).
func (e *Env) logger() *slog.Logger {
	if e == nil || e.log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return e.log
}

func (e *Env) exists(p string) bool {
	if e == nil || e.Exists == nil {
		return app.DefaultExists(p)
	}
	return e.Exists(p)
}

func (e *Env) getenv(k string) string {
	if e == nil || e.Getenv == nil {
		return os.Getenv(k)
	}
	return e.Getenv(k)
}

func (e *Env) explainer(o *app.LLMOptions) (app.Explainer, error) {
	if e == nil || e.Explainer == nil {
		return app.NewExplainer(o)
	}
	return e.Explainer(o)
}

func (e *Env) isTerminal(w io.Writer) bool {
	if e != nil && e.Terminal != nil {
		return e.Terminal(w)
	}
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// columns: the terminal's width from COLUMNS (0: the console's default).
func (e *Env) columns() int {
	n, err := strconv.Atoi(strings.TrimSpace(e.getenv("COLUMNS")))
	if err != nil || n < 40 || n > 1000 {
		return 0
	}
	return n
}

func (e *Env) awsKeys() app.AWSKeyConnector {
	if e == nil || e.AWSKeys == nil {
		return app.ConnectAWSKeys
	}
	return e.AWSKeys
}

func (e *Env) now() time.Time {
	if e == nil || e.Now == nil {
		return time.Now()
	}
	return e.Now()
}

// DefaultEnv connects to AWS with the SDK's default configuration chain,
// and to clusters through kubeconfig contexts or EKS tokens.
func DefaultEnv() *Env {
	env := &Env{AWS: app.ConnectAWS, K8s: app.K8sConnector{Kubeconfig: app.ConnectKubeconfig, EKS: app.ConnectEKS}}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		env.NewLinks = os.Stdin
	}
	return env
}

// awsFlags are the live AWS flags of scan and collect-snapshot.
type awsFlags struct {
	live        bool
	profile     string
	regions     list
	roles       list
	externalID  string
	concurrency int
	timeout     time.Duration
	attempts    int
	overall     time.Duration
	// keys: access keys typed into darb serve's page (no flag sets them):
	// the only credentials then, instead of the profile.
	keys *app.AWSKeys
}

func (a *awsFlags) on(fs *flag.FlagSet, withLive bool) {
	if withLive {
		fs.BoolVar(&a.live, "live-aws", false, "collect AWS live, read-only (docs/PERMISSIONS.md)")
	}
	fs.StringVar(&a.profile, "aws-profile", "", "AWS shared configuration profile (the SDK reads its credentials)")
	fs.Var(&a.regions, "aws-region", "region of the regional services (repeatable; default: the profile's region)")
	fs.Var(&a.roles, "aws-assume-role", "collect the account of this role, assumed with sts:AssumeRole (repeatable)")
	fs.StringVar(&a.externalID, "aws-external-id", "", "external ID for --aws-assume-role")
	fs.IntVar(&a.concurrency, "aws-concurrency", 4, "calls in flight per service and region")
	fs.DurationVar(&a.timeout, "aws-call-timeout", 30*time.Second,
		"timeout of each HTTP attempt of an AWS API call: one page, one retry (before item 16, of a whole listing)")
	fs.IntVar(&a.attempts, "aws-max-attempts", 5,
		"attempts per AWS request, the first included; only throttling, 5xx, network errors and timed-out attempts are retried")
	fs.DurationVar(&a.overall, "aws-timeout", 15*time.Minute,
		"overall timeout of the AWS collection; on expiry the partial result is kept and every unfinished call is a timeout gap (exit 3)")
}

// options connects and returns the collection options.
func (a *awsFlags) options(ctx context.Context, env *Env) (*app.AWSLive, error) {
	if a.concurrency < 1 || a.timeout <= 0 || a.attempts < 1 || a.overall <= 0 {
		return nil, fmt.Errorf("%w: --aws-concurrency and --aws-max-attempts must be at least 1, --aws-call-timeout and --aws-timeout positive", errUsage)
	}
	so := app.AWSRequests{AttemptTimeout: a.timeout, MaxAttempts: a.attempts}
	connect := func() (app.AWSFactory, []string, error) { return env.AWS(ctx, a.profile, a.regions, so) }
	if a.keys != nil {
		connect = func() (app.AWSFactory, []string, error) { return env.awsKeys()(ctx, a.keys, a.regions, so) }
	}
	factory, regions, err := connect()
	if err != nil {
		return nil, err
	}
	o := &app.AWSLive{Factory: factory, Regions: regions, Concurrency: a.concurrency, Timeout: a.overall}
	for _, r := range a.roles {
		o.Targets = append(o.Targets, app.AWSTarget{RoleARN: r, ExternalID: a.externalID})
	}
	return o, nil
}

var errUsage = errors.New("usage")

// collectSnapshot: `darb collect-snapshot --out DIR [AWS flags]` collects
// live, read-only, and writes a darb-snapshot/v1 bundle to DIR (a new
// directory), which `scan --aws-snapshot DIR` reads offline.
//
// The bundle is written atomically: DIR is a complete bundle or nothing
// (Ctrl-C leaves nothing). On the overall timeout (--aws-timeout) the
// partial bundle is written, every unfinished call in its manifest.
//
// Exit codes: 0 every call succeeded; 3 the bundle was written but some
// calls failed or timed out (recorded in its manifest), or nothing was
// collected (no bundle); 2 usage or configuration error.
func collectSnapshot(ctx context.Context, args []string, stdout, stderr io.Writer, env *Env) ExitCode {
	var out string
	var force bool
	a := &awsFlags{}
	fs := flag.NewFlagSet("collect-snapshot", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&out, "out", "", "directory to create for the bundle (must not exist, unless --force)")
	fs.BoolVar(&force, "force", false, "replace an existing bundle at --out (only a darb snapshot bundle is replaced)")
	a.on(fs, false)
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || out == "" {
		_, _ = fmt.Fprintln(stderr, "usage: darb collect-snapshot --out DIR [--force] [--aws-profile P] [--aws-region R]... [--aws-assume-role ARN]...")
		return ExitUsage
	}
	if _, err := os.Lstat(out); err == nil {
		switch {
		case !force:
			_, _ = fmt.Fprintln(stderr, "darb:", out, "exists; collect-snapshot writes a new directory (--force replaces an existing bundle)")
			return ExitUsage
		case !app.IsSnapshot(out):
			_, _ = fmt.Fprintln(stderr, "darb:", out, "exists and is not a darb snapshot bundle; --force replaces only a bundle")
			return ExitUsage
		}
	}
	opts, err := a.options(ctx, env)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitUsage
	}
	res, err := app.CollectSnapshot(ctx, opts, out, force)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		printFailed(stderr, res)
		if errors.Is(err, app.ErrSnapshotExists) {
			return ExitUsage // created while collecting
		}
		return ExitIncomplete
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s: %d account(s) (%s), %d API calls, %d failed\n",
		out, len(res.Accounts), strings.Join(res.Accounts, ", "), res.Calls, len(res.Failed))
	printFailed(stdout, res)
	if len(res.Failed) > 0 {
		return ExitIncomplete
	}
	return ExitOK
}

func printFailed(w io.Writer, res *app.SnapshotResult) {
	if res == nil {
		return
	}
	for i := range res.Failed {
		g := &res.Failed[i]
		_, _ = fmt.Fprintf(w, "  %s %s %s:%s %s: %s\n", g.Kind, g.Account, g.Service, g.API, g.Address, g.Detail)
	}
}
