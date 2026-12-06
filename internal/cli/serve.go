package cli

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/r3oof-900/darb/internal/serve"
)

// serveCmd: darb serve [--port N] [--no-browser]. It listens on 127.0.0.1
// only (no option changes that), prints or opens the link that opens a
// session, and runs until interrupted (docs/SERVE.md).
func serveCmd(ctx context.Context, args []string, stdout, stderr io.Writer, env *Env) ExitCode {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 0, "port on 127.0.0.1 (default: a free port the system chooses)")
	noBrowser := fs.Bool("no-browser", false, "print the link instead of opening a browser")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "darb: serve takes no arguments, not %q\n", fs.Args())
		return ExitUsage
	}
	if *port < 0 || *port > 65535 {
		_, _ = fmt.Fprintf(stderr, "darb: --port is 1-65535 (or 0, the default: a free port), not %d\n", *port)
		return ExitUsage
	}
	err := serve.Run(ctx, &serve.Options{Port: *port, NoBrowser: *noBrowser, Out: stdout, Log: env.log})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "darb:", err)
		return ExitUsage
	}
	return ExitOK
}
