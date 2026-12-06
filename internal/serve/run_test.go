package serve

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Run listens on 127.0.0.1 only, writes the launch file in the cache
// directory (0700, the file 0600, a meta refresh and no script), opens it,
// removes it once the token is used and when it stops, and removes the
// files a crashed run left.
func TestRunListensOnLoopbackAndHandlesTheLaunchFile(t *testing.T) {
	cache := t.TempDir()
	dir := filepath.Join(cache, "darb")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "darb-open-123.html")
	other := filepath.Join(dir, "keep.txt")
	for _, p := range []string{stale, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var opened string
	ctx, cancel := context.WithCancel(t.Context())
	out := &bytes.Buffer{}
	done := make(chan error, 1)
	ready := make(chan *Server, 1)
	go func() {
		done <- Run(ctx, &Options{
			Out: out, CacheDir: func() (string, error) { return cache, nil },
			Open:  func(p string) error { opened = p; return nil },
			Ready: func(s *Server) { ready <- s },
		})
	}()
	s := <-ready
	if !strings.HasPrefix(s.Addr(), "127.0.0.1:") {
		t.Errorf("listens on %s", s.Addr())
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("a launch file of an earlier run is still there")
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("a file that is not a launch file was removed")
	}
	data, err := os.ReadFile(opened) //nolint:gosec // G304: the test's own temporary directory
	if err != nil {
		t.Fatalf("the launch file: %v", err)
	}
	if !strings.Contains(string(data), `http-equiv="refresh"`) || strings.Contains(string(data), "<script") ||
		!strings.Contains(string(data), "http://127.0.0.1:") || !strings.Contains(string(data), "#token=") {
		t.Errorf("the launch file:\n%s", data)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(opened); fi.Mode().Perm() != 0o600 {
			t.Errorf("launch file mode %v, want 0600", fi.Mode().Perm())
		}
		if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
			t.Errorf("launch directory mode %v, want 0700", fi.Mode().Perm())
		}
	}
	if strings.Contains(out.String(), "#token=") {
		t.Errorf("the link was printed though the browser opened: %q", out)
	}
	token := strings.TrimSuffix(strings.SplitN(strings.SplitN(string(data), "#token=", 2)[1], `"`, 2)[0], "\n")
	resp := realPost(t, s, `{"token":"`+token+`"}`)
	if resp != http.StatusOK {
		t.Fatalf("exchange over the network: %d", resp)
	}
	if _, err := os.Stat(opened); !os.IsNotExist(err) {
		t.Error("the launch file is still there after the exchange")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// realPost exchanges a token with a real HTTP request to the listening
// server.
func realPost(t *testing.T, s *Server, body string) int {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+s.Addr()+"/api/v1/session", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+s.Addr())
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// A browser that cannot be opened (or --no-browser) means the link is
// printed, and the server runs on; the launch file does not stay.
func TestNoBrowserPrintsTheLink(t *testing.T) {
	for name, o := range map[string]*Options{
		"--no-browser":     {NoBrowser: true},
		"the opener fails": {Open: func(string) error { return os.ErrNotExist }},
	} {
		cache := t.TempDir()
		out := &bytes.Buffer{}
		ctx, cancel := context.WithCancel(t.Context())
		ready := make(chan *Server, 1)
		o.Out, o.CacheDir, o.Ready = out, func() (string, error) { return cache, nil }, func(s *Server) { ready <- s }
		done := make(chan error, 1)
		go func() { done <- Run(ctx, o) }()
		s := <-ready
		if !strings.Contains(out.String(), "http://"+s.Addr()+"/#token=") {
			t.Errorf("%s: the link is not printed: %q", name, out)
		}
		left, _ := filepath.Glob(filepath.Join(cache, "darb", launchPattern))
		if len(left) != 0 {
			t.Errorf("%s: a launch file stays: %v", name, left)
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Stopping is a normal stop even when a connection was opened and never
// used (a browser connects ahead): Run returns nil within the grace, not an
// error after net/http's five seconds.
func TestStopWithAnIdleConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan *Server, 1)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, &Options{NoBrowser: true, Ready: func(s *Server) { ready <- s }})
	}()
	s := <-ready
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	start := time.Now()
	cancel()
	if err := <-done; err != nil {
		t.Errorf("stop with an idle connection: %v", err)
	}
	if d := time.Since(start); d > shutdownGrace+time.Second {
		t.Errorf("stopping took %v", d)
	}
}

// lockedBuffer is an Out written by the server's goroutines and read by
// the test; each write is signalled.
type lockedBuffer struct {
	mu    sync.Mutex
	b     bytes.Buffer
	wrote chan struct{}
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n, err := l.b.Write(p)
	select {
	case l.wrote <- struct{}{}:
	default:
	}
	return n, err
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// links: the tokens of the links printed so far.
func (l *lockedBuffer) links() []string {
	var out []string
	for _, m := range regexp.MustCompile(`#token=([A-Za-z0-9_-]+)`).FindAllStringSubmatch(l.String(), -1) {
		out = append(out, m[1])
	}
	return out
}

// With a terminal (NewLinks), Enter prints a new link; the earlier link,
// unused, stops working, and the new one works once. Without one, no new
// link is offered.
func TestEnterPrintsANewLink(t *testing.T) {
	in, typed := io.Pipe()
	defer func() { _ = typed.Close() }()
	out := &lockedBuffer{wrote: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan *Server, 1)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, &Options{NoBrowser: true, Out: out, NewLinks: in, Ready: func(s *Server) { ready <- s }})
	}()
	s := <-ready
	if !strings.Contains(out.String(), "press Enter for a new link") || len(out.links()) != 1 {
		t.Fatalf("at start: %q", out)
	}
	if _, err := typed.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for len(out.links()) < 2 {
		select {
		case <-out.wrote:
		case <-deadline:
			t.Fatalf("no new link: %q", out)
		}
	}
	links := out.links()
	if links[0] == links[1] {
		t.Fatal("the new link is the old one")
	}
	if code := realPost(t, s, `{"token":"`+links[0]+`"}`); code != http.StatusUnauthorized {
		t.Errorf("the earlier link: %d", code)
	}
	if code := realPost(t, s, `{"token":"`+links[1]+`"}`); code != http.StatusOK {
		t.Errorf("the new link: %d", code)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	quiet := &lockedBuffer{wrote: make(chan struct{}, 1)}
	ctx, cancel = context.WithCancel(t.Context())
	go func() { done <- Run(ctx, &Options{NoBrowser: true, Out: quiet, Ready: func(*Server) { cancel() }}) }()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(quiet.String(), "Enter") {
		t.Errorf("without a terminal: %q", quiet)
	}
}
