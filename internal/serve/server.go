package serve

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/r3oof-900/darb/internal/serve/browser"
	"github.com/r3oof-900/darb/pkg/schema"
)

// loopback is the only address darb serve listens on (no option changes
// it in this version), and the host of the link it prints.
const loopback = "127.0.0.1"

// Options configures darb serve.
type Options struct {
	// Port is the port to listen on; 0 lets the system choose a free one.
	Port int
	// NoBrowser prints the link instead of opening a browser.
	NoBrowser bool
	// Out receives the link and what the server says; Log its warnings
	// (redacted by the caller's handler; nothing secret is logged).
	Out io.Writer
	Log *slog.Logger
	// CacheDir is where the launch file goes (os.UserCacheDir), Open opens
	// it (browser.Open), Now is the clock (time.Now): tests replace them.
	CacheDir func() (string, error)
	Open     func(path string) error
	Now      func() time.Time
	// Ready, when set, is called once the server listens (tests).
	Ready func(s *Server)
	// Report is the report the API serves (darb serve --snapshot: scanned
	// once at start); nil: no scan loaded. A live scan replaces it. Fixer
	// remediates its path findings on demand (nil: none).
	Report *schema.Report
	Fixer  Fixer
	// Scanner runs live scans (POST /api/v1/scans); nil: none.
	Scanner Scanner
	// ExportDir is darb serve --out DIR, checked (CheckExportDir): where a
	// fix the page exports is written, each in a new directory. Empty:
	// exports are off. The page never names a path.
	ExportDir string
	// LLM configures the AI explanation (Settings, "Explain with AI");
	// its New nil: off.
	LLM LLM
	// AllowDirs are darb serve --allow-dir, checked (CheckAllowDirs): the
	// directories whose files a scan may read. Empty: none.
	AllowDirs []string
	// NewLinks, when set, is read line by line: each line (Enter) makes a
	// new launch token and prints its link, for a new tab or browser. The
	// caller sets it only when standard input is an interactive terminal.
	NewLinks io.Reader
}

// Server is one darb serve process: its port, its launch token and its
// sessions, all in memory.
type Server struct {
	port     int
	log      *slog.Logger
	sessions *sessions
	launch   *launchFile
	handler  http.Handler
	// cur is the report the read API serves (the snapshot's, then the last
	// live scan's that succeeded) and when it was loaded; nil: none.
	cur     atomic.Pointer[loaded]
	now     func() time.Time
	scanner Scanner
	scans   scans
	// base is the context of live scans: Run's, so stopping the server
	// cancels a running scan.
	base      context.Context
	heartbeat time.Duration
	// out is --out, opened at start (nil: exports are off); every export
	// is written through it. previews: the exports shown, to write.
	out      *os.Root
	outPath  string
	previews previews
	// llm: the AI explanation's settings, key, consents and previews, in
	// memory only.
	llm *llmState
	// allow: --allow-dir, resolved; keys: each session's AWS keys.
	allow []string
	keys  awsKeys
	// hist: this server's scans (tools.go).
	hist history
}

// loaded is the report the read API serves, when this server loaded it,
// and the fixer of its scan (and its exporter, when the fixer is one):
// together, so that a reader never sees one without the others.
type loaded struct {
	rep *schema.Report
	at  time.Time
	fix Fixer
	exp Exporter
}

// load makes rep the report the read API serves (nil: none), with the
// fixer of its scan (nil: none).
func (s *Server) load(rep *schema.Report, fix Fixer) {
	if rep == nil {
		s.cur.Store(nil)
		return
	}
	exp, _ := fix.(Exporter)
	s.cur.Store(&loaded{rep: rep, at: s.now().UTC(), fix: fix, exp: exp})
}

// loadedReport: the report served, or nil.
func (s *Server) loadedReport() *schema.Report {
	if l := s.cur.Load(); l != nil {
		return l.rep
	}
	return nil
}

// Addr is the address the server listens on.
func (s *Server) Addr() string { return net.JoinHostPort(loopback, strconv.Itoa(s.port)) }

func newServer(port int, log *slog.Logger, now func() time.Time, rep *schema.Report, fix Fixer) (*Server, error) {
	s := &Server{port: port, log: log, launch: &launchFile{}, base: context.Background(), heartbeat: heartbeat, now: now, llm: newLLMState(LLM{}), keys: awsKeys{now: now}}
	s.load(rep, fix)
	if rep != nil {
		s.hist.add("snapshot at start", s.cur.Load())
	}
	s.sessions = newSessions(now, s.launch.remove)
	h, err := s.routes()
	if err != nil {
		return nil, err
	}
	s.handler = s.secure(h)
	return s, nil
}

// Run serves until ctx is done, then stops: the sessions end with the
// process, and the launch file is removed.
func Run(ctx context.Context, o *Options) error {
	defaults(o)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(loopback, strconv.Itoa(o.Port)))
	if err != nil {
		return fmt.Errorf("serve: listen on %s port %d: %w", loopback, o.Port, err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return errors.New("serve: not a TCP listener")
	}
	s, err := newServer(addr.Port, o.Log, o.Now, o.Report, o.Fixer)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer s.launch.remove()
	s.scanner, s.base, s.llm, s.allow = o.Scanner, ctx, newLLMState(o.LLM), o.AllowDirs
	go s.keys.janitor(ctx)
	if o.ExportDir != "" {
		root, rerr := os.OpenRoot(o.ExportDir)
		if rerr != nil {
			_ = ln.Close()
			return fmt.Errorf("serve: --out: %w", rerr)
		}
		defer func() { _ = root.Close() }()
		s.out, s.outPath = root, o.ExportDir
	}
	token, err := s.sessions.newLaunch()
	if err != nil {
		_ = ln.Close()
		return err
	}
	s.announce(o, fmt.Sprintf("http://%s:%d/#token=%s", loopback, s.port, token))
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(o.Log.Handler(), slog.LevelWarn),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	if o.NewLinks != nil {
		_, _ = fmt.Fprintln(o.Out, "darb serve: press Enter for a new link (a new tab or browser needs one)")
		go s.newLinks(ctx, o)
	}
	if o.Ready != nil {
		o.Ready(s)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
	}
	// Requests in flight get a short grace; then whatever is still open is
	// closed. A connection a browser opened ahead and never used counts as
	// active for five seconds in net/http: stopping must not wait on it,
	// nor fail because of it (Ctrl+C is a normal stop).
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil {
		_ = srv.Close()
	}
	// A running scan was cancelled with ctx; its end is waited for as long
	// as the requests' grace.
	s.scans.wait(stop)
	_, _ = fmt.Fprintln(o.Out, "darb serve: stopped")
	return nil
}

// shutdownGrace: how long requests in flight may finish when the server
// stops.
const shutdownGrace = 2 * time.Second

func defaults(o *Options) {
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.CacheDir == nil {
		o.CacheDir = os.UserCacheDir
	}
	if o.Open == nil {
		o.Open = browser.Open
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

// announce opens the link in a browser through the launch file (the token
// stays out of the opener's command line), or prints it: with
// --no-browser, or when the file cannot be written or the browser opened.
func (s *Server) announce(o *Options, link string) {
	if !o.NoBrowser {
		err := s.openLaunch(o, link)
		if err == nil {
			_, _ = fmt.Fprintf(o.Out, "darb serve: opened in your browser (http://%s:%d/). Ctrl+C stops it.\n", loopback, s.port)
			return
		}
		o.Log.Warn("serve: no browser opened; open the link printed below", "error", err)
	}
	_, _ = fmt.Fprintf(o.Out, "darb serve: open %s\n(the link works once; Ctrl+C stops the server)\n", link)
}

// newLinks prints a new link for each line read from o.NewLinks, until
// ctx is done or the input ends. A new token replaces the one before: an
// unused earlier link stops working.
func (s *Server) newLinks(ctx context.Context, o *Options) {
	sc := bufio.NewScanner(o.NewLinks)
	for sc.Scan() {
		if ctx.Err() != nil {
			return
		}
		token, err := s.sessions.newLaunch()
		if err != nil {
			o.Log.Warn("serve: no new link", "error", err)
			continue
		}
		s.launch.remove() // the launch file's token is replaced
		_, _ = fmt.Fprintf(o.Out, "darb serve: open http://%s:%d/#token=%s\n(the link works once)\n", loopback, s.port, token)
	}
}

func (s *Server) openLaunch(o *Options, link string) error {
	path, err := writeLaunch(o.CacheDir, link)
	if err != nil {
		return err
	}
	s.launch.set(path)
	if err := o.Open(path); err != nil {
		s.launch.remove()
		return err
	}
	return nil
}
