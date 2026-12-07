package cli

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

// serveCmd: darb serve [--snapshot DIR] [--port N] [--no-browser]
// [--aws-region R]...  It
// listens on 127.0.0.1 only (no option changes that), prints or opens the
// link that opens a session, and runs until interrupted (docs/SERVE.md).
// With --snapshot, the snapshot is scanned once, at start, exactly as
// darb scan --aws-snapshot DIR scans it, and the API serves that report.
// The page can run live scans (POST /api/v1/scans, liveScanner): each
// one that succeeds replaces the report served. When standard input is an
// interactive terminal, Enter prints a new link (Env.NewLinks).
func serveCmd(ctx context.Context, args []string, stdout, stderr io.Writer, env *Env) ExitCode {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 0, "port on 127.0.0.1 (default: a free port the system chooses)")
	noBrowser := fs.Bool("no-browser", false, "print the link instead of opening a browser")
	snapshot := fs.String("snapshot", "", "scan this snapshot bundle (darb collect-snapshot) at start and serve its report")
	var regions list
	fs.Var(&regions, "aws-region", "a region live scans may choose, beside those of the AWS config file and AWS_REGION (repeatable)")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	for _, r := range regions {
		if !regionName(r) {
			_, _ = fmt.Fprintf(stderr, "darb: --aws-region %q is not a region (like us-east-1)\n", r)
			return ExitUsage
		}
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "darb: serve takes no arguments, not %q\n", fs.Args())
		return ExitUsage
	}
	if *port < 0 || *port > 65535 {
		_, _ = fmt.Fprintf(stderr, "darb: --port is 1-65535 (or 0, the default: a free port), not %d\n", *port)
		return ExitUsage
	}
	var rep *schema.Report
	var fix serve.Fixer
	if *snapshot != "" {
		r, x, code := snapshotReport(ctx, *snapshot, stderr, env)
		if r == nil {
			return code
		}
		rep, fix = r, x
	}
	err := serve.Run(ctx, &serve.Options{
		Port: *port, NoBrowser: *noBrowser, Out: stdout, Log: env.log, Report: rep, Fixer: fix,
		Scanner: &liveScanner{env: env, regions: regions}, NewLinks: env.NewLinks,
	})
	if err != nil {
		// A server that cannot start or stops on an error (a port in use):
		// a failure at run time, not a usage error.
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitInternal
	}
	return ExitOK
}

// snapshotReport scans dir as darb scan --aws-snapshot DIR does (the same
// flags, defaults and pipeline: buildReport) and returns the report.
func snapshotReport(ctx context.Context, dir string, stderr io.Writer, env *Env) (*schema.Report, *fixer, ExitCode) {
	f, ok := parseScan([]string{"--aws-snapshot", dir, "--format", "json"}, stderr)
	if !ok {
		return nil, nil, ExitUsage
	}
	return buildReport(ctx, f, stderr, env)
}
