package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/rules/catalog"
	"github.com/r3oof-900/darb/pkg/schema"
)

// Phase 10, end to end: darb serve with --allow-dir and --out, driven as
// the page drives it, on a copy of a fixture in a temporary directory
// (never the repository's files).

// isolate points the AWS and Kubernetes configuration at empty files:
// these tests never read the machine's.
func isolate(t *testing.T) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "empty")
	writeTestFile(t, empty, "")
	for _, k := range []string{"AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "KUBECONFIG"} {
		t.Setenv(k, empty)
	}
	for _, k := range []string{"AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(k, "")
	}
}

// startServe runs darb serve ARGS... and opens a session on it.
func startServe(t *testing.T, args ...string) *client {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	pr, pw := io.Pipe()
	done := make(chan ExitCode, 1)
	errBuf := &strings.Builder{}
	go func() { done <- Run(ctx, append([]string{"serve", "--no-browser"}, args...), pw, errBuf) }()
	c := connect(t, pr)
	t.Cleanup(func() {
		cancel()
		if code := <-done; code != ExitOK {
			t.Errorf("serve: exit %d: %s", code, errBuf)
		}
	})
	return c
}

// call sends METHOD path with a JSON body (or none) as the page does.
func (c *client) call(method, path, body string) (code int, data []byte, h http.Header) {
	c.t.Helper()
	var rd io.Reader = http.NoBody
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(c.t.Context(), method, c.base+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	req.AddCookie(c.cookie)
	req.Header.Set("X-Darb-Session", c.header)
	if method != http.MethodGet {
		req.Header.Set("Origin", c.base)
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err = io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp.StatusCode, data, resp.Header
}

// scanLocal starts a scan of the fixture's Terraform and manifests under
// the first --allow-dir and waits for it to end; it returns its state.
func (c *client) scanLocal() string {
	c.t.Helper()
	code, data, _ := c.call(http.MethodPost, "/api/v1/scans", `{"local":{"root":0,"terraform":["terraform"],"k8s":["k8s"]}}`)
	if code != http.StatusAccepted && code != http.StatusOK {
		c.t.Fatalf("scan: %d %s", code, data)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		var st struct {
			LiveScan *struct{ ID, State string } `json:"live_scan"`
		}
		c.get("/api/v1/status", &st)
		if st.LiveScan != nil && st.LiveScan.State != "running" {
			return st.LiveScan.State
		}
		time.Sleep(50 * time.Millisecond)
	}
	c.t.Fatal("the scan did not end")
	return ""
}

func arabic(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Arabic, r) {
			return true
		}
	}
	return false
}

// 10.1: a scan of local files under --allow-dir serves what darb scan
// reports; the reports download in every format, as attachments; the
// rules come in both languages; the template explanation of a finding
// is in the language asked.
func TestPanelScansLocalFilesAndDownloadsReports(t *testing.T) {
	isolate(t)
	dir := copyFixture(t, "01_classic/vulnerable")
	_, scanJSON, _ := run(t, append(append([]string{"scan"}, inputArgs(dir)...), "--format", "json")...)
	c := startServe(t, "--allow-dir", dir)
	if st := c.scanLocal(); st != "done" {
		t.Fatalf("scan: %s", st)
	}
	sameAsScan(t, c, scanJSON)
	fp := firstPath(t, mustReport(t, scanJSON))

	pathTitle := ""
	if m := findRule(t, "DARB-PATH-001"); m != nil {
		pathTitle = m.In("ar").Title
	}
	for format, want := range map[string]string{
		"html": "<!doctype html", "markdown": "# ", "json": `"darb-report/v1"`, "sarif": `"version": "2.1.0"`,
		"junit": "<testsuites", "dot": "digraph", "graph": `"nodes"`,
	} {
		code, data, h := c.call(http.MethodGet, "/api/v1/report?format="+format, "")
		if code != http.StatusOK || !strings.Contains(strings.ToLower(string(data)), strings.ToLower(want)) {
			t.Errorf("%s: %d %.120s", format, code, data)
		}
		if cd := h.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment; filename=") {
			t.Errorf("%s: Content-Disposition %q", format, cd)
		}
	}
	for _, format := range []string{"html", "markdown"} {
		_, ar, _ := c.call(http.MethodGet, "/api/v1/report?format="+format+"&lang=ar", "")
		if !strings.Contains(string(ar), pathTitle) {
			t.Errorf("%s --lang ar has no Arabic rule title %q", format, pathTitle)
		}
		_, en, _ := c.call(http.MethodGet, "/api/v1/report?format="+format, "")
		if arabic(string(en)) {
			t.Errorf("%s in English holds Arabic", format)
		}
	}
	if _, html, _ := c.call(http.MethodGet, "/api/v1/report?format=html&lang=ar", ""); !bytes.Contains(html, []byte(`dir="rtl"`)) {
		t.Error("the Arabic HTML report is not right to left")
	}
	if code, _, _ := c.call(http.MethodGet, "/api/v1/report?format=pdf", ""); code != http.StatusBadRequest {
		t.Errorf("an unknown format: %d", code)
	}

	var listed struct {
		Rules []struct {
			ID, Title, Rationale string
			TitleAR              string `json:"title_ar"`
			RationaleAR          string `json:"rationale_ar"`
		}
	}
	c.get("/api/v1/rules", &listed)
	reg, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Rules) != len(reg.Rules()) || len(listed.Rules) != 13 {
		t.Fatalf("%d rules, the catalog has %d", len(listed.Rules), len(reg.Rules()))
	}
	for _, r := range listed.Rules {
		if !arabic(r.TitleAR) || !arabic(r.RationaleAR) || arabic(r.Title) || arabic(r.Rationale) {
			t.Errorf("%s: %q / %q", r.ID, r.TitleAR, r.RationaleAR)
		}
	}

	for lang, check := range map[string]func(string) bool{"ar": arabic, "en": func(s string) bool { return !arabic(s) }} {
		var e schema.Explanation
		c.get("/api/v1/findings/"+fp+"/explanation?lang="+lang, &e)
		if e.Summary == "" || !check(e.Summary) {
			t.Errorf("explanation in %s: %q", lang, e.Summary)
		}
	}
	if code, _, _ := c.call(http.MethodGet, "/api/v1/findings/"+fp+"/explanation?lang=fr", ""); code != http.StatusBadRequest {
		t.Errorf("lang=fr: %d", code)
	}
}

// 10.1: the page names files only below an --allow-dir root: a path out
// of it, through .. or a link, is refused; browsing lists names, never a
// path of the machine.
func TestPanelPathsStayBelowAllowDir(t *testing.T) {
	isolate(t)
	dir := copyFixture(t, "01_classic/vulnerable")
	outside := t.TempDir()
	writeTestFile(t, filepath.Join(outside, "main.tf"), `resource "aws_s3_bucket" "b" {}`)
	linked := os.Symlink(outside, filepath.Join(dir, "elsewhere")) == nil
	c := startServe(t, "--allow-dir", dir)

	code, data, _ := c.call(http.MethodGet, "/api/v1/fs?root=0", "")
	if code != http.StatusOK || !strings.Contains(string(data), `"terraform"`) || strings.Contains(string(data), filepath.ToSlash(dir)) || strings.Contains(string(data), dir) {
		t.Fatalf("browse: %d %s", code, data)
	}
	refused := []string{"..", "../..", "terraform/../..", "/etc", `C:\Windows`}
	if linked {
		refused = append(refused, "elsewhere")
	}
	if runtime.GOOS == "windows" {
		refused = append(refused, "NUL", "terraform/COM1") // reserved names (filepath.IsLocal)
	}
	for _, p := range refused {
		if code, data, _ := c.call(http.MethodGet, "/api/v1/fs?root=0&path="+p, ""); code != http.StatusBadRequest {
			t.Errorf("browse %s: %d %s", p, code, data)
		}
		body := `{"local":{"root":0,"terraform":["` + strings.ReplaceAll(p, `\`, `\\`) + `"]}}`
		if code, data, _ := c.call(http.MethodPost, "/api/v1/scans", body); code != http.StatusBadRequest || !strings.Contains(string(data), "fs_refused") {
			t.Errorf("scan %s: %d %s", p, code, data)
		}
	}
	// A plan that is not JSON text (a binary plan would need terraform).
	writeTestFile(t, filepath.Join(dir, "binary.json"), "\x00tfplan")
	if code, data, _ := c.call(http.MethodPost, "/api/v1/scans", `{"local":{"root":0,"terraform":["terraform"],"plans":["binary.json"]}}`); code != http.StatusBadRequest || !strings.Contains(string(data), "not a plan in JSON") {
		t.Errorf("a binary plan: %d %s", code, data)
	}
	// A file where a directory is expected, and a root that does not exist.
	if code, _, _ := c.call(http.MethodPost, "/api/v1/scans", `{"local":{"root":0,"terraform":["terraform/role.tf"]}}`); code != http.StatusBadRequest {
		t.Errorf("a file as the Terraform directory: %d", code)
	}
	if code, _, _ := c.call(http.MethodPost, "/api/v1/scans", `{"local":{"root":7,"terraform":["terraform"]}}`); code != http.StatusBadRequest {
		t.Errorf("root 7: %d", code)
	}
	if !linked {
		t.Log("no symbolic link could be made here: the link case was not run")
	}
}

// findRule: the catalog's rule ID.
func findRule(t *testing.T, id string) *rules.Meta {
	t.Helper()
	reg, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reg.Rules() {
		if m := r.Meta(); m.ID == id {
			return &m
		}
	}
	t.Fatalf("no rule %s", id)
	return nil
}

func mustReport(t *testing.T, js string) *schema.Report {
	t.Helper()
	var r schema.Report
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}
