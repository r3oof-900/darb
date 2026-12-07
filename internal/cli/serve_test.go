package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

var serveLink = regexp.MustCompile(`http://127\.0\.0\.1:(\d+)/#token=([A-Za-z0-9_-]+)`)

// client is a session on a running darb serve: the page's two secrets.
type client struct {
	t      *testing.T
	base   string
	cookie *http.Cookie
	header string
}

// connect reads the link the server prints on out and opens a session,
// as the page does.
func connect(t *testing.T, out io.Reader) *client {
	t.Helper()
	sc := bufio.NewScanner(out)
	var m []string
	for sc.Scan() {
		if m = serveLink.FindStringSubmatch(sc.Text()); m != nil {
			break
		}
	}
	if m == nil {
		t.Fatal("no link printed")
	}
	go func() { _, _ = io.Copy(io.Discard, out) }() // the rest of what the server prints
	c := &client{t: t, base: "http://127.0.0.1:" + m[1]}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.base+"/api/v1/session", strings.NewReader(`{"token":"`+m[2]+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", c.base)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct{ Session string }
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&body) != nil || len(resp.Cookies()) != 1 {
		t.Fatalf("session: %d", resp.StatusCode)
	}
	c.cookie, c.header = resp.Cookies()[0], body.Session
	return c
}

func (c *client) get(path string, v any) {
	c.t.Helper()
	req, err := http.NewRequestWithContext(c.t.Context(), http.MethodGet, c.base+path, http.NoBody)
	if err != nil {
		c.t.Fatal(err)
	}
	req.AddCookie(c.cookie)
	req.Header.Set("X-Darb-Session", c.header)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(v) != nil {
		c.t.Fatalf("GET %s: %d", path, resp.StatusCode)
	}
}

// sameAsScan: the API serves what darb scan --format json writes: the
// same findings, in the same order, with the same scores and severities;
// /paths, the path findings among them in that order.
func sameAsScan(t *testing.T, c *client, scanJSON string) {
	t.Helper()
	var want schema.Report
	if err := json.Unmarshal([]byte(scanJSON), &want); err != nil {
		t.Fatal(err)
	}
	var got struct{ Findings []schema.Finding }
	c.get("/api/v1/findings", &got)
	if len(got.Findings) != len(want.Findings) || len(want.Findings) == 0 {
		t.Fatalf("the API has %d findings, the scan %d", len(got.Findings), len(want.Findings))
	}
	var wantPaths []string
	for i := range want.Findings {
		g, w := &got.Findings[i], &want.Findings[i]
		if g.Fingerprint != w.Fingerprint || g.Score != w.Score || g.Severity != w.Severity || g.CutCost != w.CutCost {
			t.Errorf("finding %d: %s %d %s, the scan %s %d %s", i, g.Fingerprint, g.Score, g.Severity, w.Fingerprint, w.Score, w.Severity)
		}
		if w.Kind == "path" {
			wantPaths = append(wantPaths, w.Fingerprint)
		}
	}
	var paths struct {
		Paths []schema.Finding
		Total int
	}
	c.get("/api/v1/paths?limit=200", &paths)
	if paths.Total != len(wantPaths) {
		t.Fatalf("/paths: %d, the scan has %d path findings", paths.Total, len(wantPaths))
	}
	for i := range paths.Paths {
		if paths.Paths[i].Fingerprint != wantPaths[i] {
			t.Errorf("path %d: %s, the scan %s", i, paths.Paths[i].Fingerprint, wantPaths[i])
		}
	}
}

// Scenario 01 (Terraform and manifests: no snapshot holds it): the report
// darb serve builds (buildReport, as darb scan) served by the API equals
// darb scan --format json.
func TestServeMatchesScanOnScenario01(t *testing.T) {
	fx := fixtures + "01_classic/vulnerable"
	code, scanJSON, errOut := run(t, "scan", fx, "--format", "json")
	if code != ExitFindings {
		t.Fatalf("scan: %d %s", code, errOut)
	}
	f, ok := parseScan([]string{fx, "--format", "json"}, io.Discard)
	if !ok {
		t.Fatal("flags")
	}
	rep, _, code := buildReport(t.Context(), f, io.Discard, &Env{log: newLogger(io.Discard, globals{logFormat: "text"})})
	if rep == nil {
		t.Fatalf("report: %d", code)
	}
	ctx, cancel := context.WithCancel(t.Context())
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- serve.Run(ctx, &serve.Options{NoBrowser: true, Out: pw, Report: rep}) }()
	sameAsScan(t, connect(t, pr), scanJSON)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// darb serve --snapshot DIR, end to end: the command scans the bundle once
// at start and its API equals darb scan --aws-snapshot DIR --format json.
func TestServeSnapshotMatchesScan(t *testing.T) {
	snap := fixtures + "39_rewrite_with_direct/vulnerable/snapshot"
	code, scanJSON, errOut := run(t, "scan", "--aws-snapshot", snap, "--format", "json")
	if code != ExitFindings {
		t.Fatalf("scan: %d %s", code, errOut)
	}
	ctx, cancel := context.WithCancel(t.Context())
	pr, pw := io.Pipe()
	done := make(chan ExitCode, 1)
	errBuf := &strings.Builder{}
	go func() { done <- Run(ctx, []string{"serve", "--snapshot", snap, "--no-browser"}, pw, errBuf) }()
	sameAsScan(t, connect(t, pr), scanJSON)
	cancel()
	if code := <-done; code != ExitOK {
		t.Fatalf("serve: exit %d: %s", code, errBuf)
	}
}

// A port in use is a failure at run time (4), not a usage error (2).
func TestServeOnABusyPort(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("not a TCP address")
	}
	port := strconv.Itoa(addr.Port)
	code, _, errOut := run(t, "serve", "--port", port, "--no-browser")
	if code != ExitInternal || !strings.Contains(errOut, "listen") {
		t.Errorf("a busy port: exit %d %q, want 4 and the listen error", code, errOut)
	}
}
