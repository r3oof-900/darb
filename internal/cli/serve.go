package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/export"
	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

// serveCmd: darb serve [--snapshot DIR] [--port N] [--no-browser]
// [--aws-region R]... [--out DIR] [--allow-dir DIR]...  It
// listens on 127.0.0.1 only (no option changes that), prints or opens the
// link that opens a session, and runs until interrupted (docs/SERVE.md).
// With --snapshot, the snapshot is scanned once, at start, exactly as
// darb scan --aws-snapshot DIR scans it, and the API serves that report.
// The page can run live scans (POST /api/v1/scans, liveScanner): each
// one that succeeds replaces the report served. When standard input is an
// interactive terminal, Enter prints a new link (Env.NewLinks). With
// --out, the page can export a fix's files there (never run them).
func serveCmd(ctx context.Context, args []string, stdout, stderr io.Writer, env *Env) ExitCode {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 0, "port on 127.0.0.1 (default: a free port the system chooses)")
	noBrowser := fs.Bool("no-browser", false, "print the link instead of opening a browser")
	snapshot := fs.String("snapshot", "", "scan this snapshot bundle (darb collect-snapshot) at start and serve its report")
	out := fs.String("out", "", "export fixes the page previews into new directories of this one (it must exist; not group- or other-writable)")
	var regions, allow list
	fs.Var(&allow, "allow-dir", "a directory whose files the page may scan, read only (repeatable; default: the current directory)")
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
	if len(allow) == 0 {
		allow = list{"."}
	}
	allowDirs, err := serve.CheckAllowDirs(allow)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitUsage
	}
	exportDir := ""
	if *out != "" {
		dir, derr := serve.CheckExportDir(*out, *snapshot)
		if derr != nil {
			_, _ = fmt.Fprintln(stderr, "darb:", derr)
			return ExitUsage
		}
		exportDir = dir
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
	err = serve.Run(ctx, &serve.Options{
		Port: *port, NoBrowser: *noBrowser, Out: stdout, Log: env.log, Report: rep, Fixer: fix, ExportDir: exportDir,
		Scanner: &liveScanner{env: env, regions: regions}, NewLinks: env.NewLinks,
		LLM: serveLLM(env), AllowDirs: allowDirs,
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
	rep, fix, code := buildReport(ctx, f, stderr, env)
	if fix != nil {
		fix.src, fix.origin = snapshotSource(dir)
	}
	return rep, fix, code
}

// snapshotSource: what an export of a snapshot's fix is built on, for its
// files and for the page. The bundle records no collection time: its
// manifest.json's modification time stands in, said to be that.
func snapshotSource(dir string) (export.Source, serve.ExportOrigin) {
	src := export.Source{Label: dir}
	o := serve.ExportOrigin{Snapshot: dir, Time: serve.TimeUnknown}
	if fi, err := os.Stat(filepath.Join(dir, "manifest.json")); err == nil {
		src.Collected = fi.ModTime().UTC()
		src.CollectedNote = "the snapshot records no collection time: this is when its manifest.json was last modified"
		o.Time = serve.TimeFromManifest
	}
	return src, o
}

// serveLLM: the AI explanation of darb serve. The page chooses the
// provider; a key in a provider's default variable at start is used for
// it (and shown as such), kept in memory only.
func serveLLM(env *Env) serve.LLM {
	keys := map[string]serve.EnvKey{}
	for _, p := range app.LLMProviders() {
		name := app.LLMDefaultKeyVariable(p)
		if v := env.getenv(name); v != "" {
			keys[p] = serve.EnvKey{Name: name, Value: v}
		}
	}
	return serve.LLM{
		DefaultModel: app.LLMDefaultModel,
		EnvKeys:      keys,
		New: func(s *serve.LLMSettings, key string) (app.Explainer, error) {
			return env.explainer(&app.LLMOptions{Provider: s.Provider, Model: s.Model, BaseURL: s.BaseURL, APIKey: key})
		},
	}
}
