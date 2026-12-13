package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

// 10.1.4: a patch is copied into --out only, and applied to the files only
// as darb remediate --write would: not in a tree git cannot vouch for,
// not in a tree that is not clean, and only the patch reviewed. All of it
// on a copy of a fixture in a temporary git repository.
func TestPanelApplyInATemporaryGitRepository(t *testing.T) {
	isolate(t)
	dir := copyFixture(t, "01_classic/vulnerable")
	out := t.TempDir()
	role := filepath.Join(dir, "terraform", "role.tf")
	before, _ := os.ReadFile(role) //nolint:gosec // G304: the test's own copy.
	c := startServe(t, "--allow-dir", dir, "--out", out)
	if st := c.scanLocal(); st != "done" {
		t.Fatalf("scan: %s", st)
	}
	var fs struct{ Findings []schema.Finding }
	c.get("/api/v1/findings", &fs)
	fp := ""
	for _, f := range fs.Findings {
		if f.Kind == "path" {
			fp = f.Fingerprint
			break
		}
	}
	if fp == "" {
		t.Fatal("no path finding")
	}
	patch := func() (hash, refused string) {
		t.Helper()
		code, data, _ := c.call(http.MethodPost, "/api/v1/fixes/"+fp+"/patch", "{}")
		var p struct {
			Hash, Refused, Diff string
			Accepted            bool
			CanCopy             bool `json:"can_copy"`
			Paths               []string
		}
		if code != http.StatusOK || json.Unmarshal(data, &p) != nil || p.Diff == "" || !p.CanCopy || len(p.Paths) != 1 || p.Paths[0] != "terraform/role.tf" {
			t.Fatalf("patch: %d %s", code, data)
		}
		return p.Hash, p.Refused
	}
	apply := func(body string) (int, string) {
		code, data, _ := c.call(http.MethodPost, "/api/v1/fixes/"+fp+"/patch/apply", body)
		return code, string(data)
	}
	unchanged := func(when string) {
		t.Helper()
		if now, _ := os.ReadFile(role); !bytes.Equal(now, before) { //nolint:gosec // G304: the test's own copy.
			t.Fatalf("%s: the scanned file changed", when)
		}
	}

	// A copy: into a new directory of --out, the scanned files untouched.
	hash, refused := patch()
	if code, data, _ := c.call(http.MethodPost, "/api/v1/fixes/"+fp+"/patch/copy", `{"hash":"`+hash+`","confirm":true}`); code != http.StatusOK {
		t.Fatalf("copy: %d %s", code, data)
	}
	copies, _ := filepath.Glob(filepath.Join(out, "darb-patch-*", "files", "terraform", "role.tf"))
	diffs, _ := filepath.Glob(filepath.Join(out, "darb-patch-*", "fix.diff"))
	if len(copies) != 1 || len(diffs) != 1 {
		t.Fatalf("the copy: %v %v", copies, diffs)
	}
	unchanged("copy")

	// Not a git tree: refused, as remediate --write refuses it.
	if !strings.Contains(refused, "cannot tell whether") {
		t.Fatalf("not a git tree: refused %q", refused)
	}
	if code, data := apply(`{"hash":"` + hash + `","confirm":true}`); code != http.StatusConflict || !strings.Contains(data, "write_refused") {
		t.Fatalf("not a git tree: %d %s", code, data)
	}
	unchanged("not a git tree")

	git(t, dir, "init", "-q")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "fixture")

	// Not clean: refused.
	writeTestFile(t, filepath.Join(dir, "notes.txt"), "uncommitted")
	hash, refused = patch()
	if !strings.Contains(refused, "is not clean") {
		t.Fatalf("dirty tree: refused %q", refused)
	}
	if code, data := apply(`{"hash":"` + hash + `","confirm":true}`); code != http.StatusConflict {
		t.Fatalf("dirty tree: %d %s", code, data)
	}
	unchanged("dirty tree")
	if err := os.Remove(filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal(err)
	}

	// Clean: no confirmation, or another patch's hash, writes nothing.
	hash, refused = patch()
	if refused != "" {
		t.Fatalf("clean tree: refused %q", refused)
	}
	if code, _ := apply(`{"hash":"` + hash + `"}`); code != http.StatusBadRequest {
		t.Fatalf("no confirm: %d", code)
	}
	if code, _ := apply(`{"hash":"0000","confirm":true}`); code != http.StatusConflict {
		t.Fatalf("another hash: %d", code)
	}
	unchanged("unconfirmed")
	code, data := apply(`{"hash":"` + hash + `","confirm":true}`)
	if code != http.StatusOK || !strings.Contains(data, "terraform/role.tf") {
		t.Fatalf("apply: %d %s", code, data)
	}
	after, _ := os.ReadFile(role) //nolint:gosec // G304: the test's own copy.
	if bytes.Equal(after, before) || !bytes.Contains(after, []byte(`Effect = "Deny", Action = ["kms:Decrypt"]`)) {
		t.Fatalf("role.tf after apply:\n%s", after)
	}

	// Rescanned: the path is gone, and History compares the two scans as
	// --baseline does.
	if st := c.scanLocal(); st != "done" {
		t.Fatalf("rescan: %s", st)
	}
	var hist struct {
		Scans []struct {
			ID      string
			Current bool
		}
	}
	c.get("/api/v1/history", &hist)
	if len(hist.Scans) != 2 {
		t.Fatalf("history: %+v", hist)
	}
	var cmp struct {
		Resolved []schema.ResolvedItem
		New      []schema.Finding
	}
	latest := ""
	for _, h := range hist.Scans {
		if h.Current {
			latest = h.ID
		}
	}
	c.get("/api/v1/history/"+latest+"/compare", &cmp)
	gone := false
	for _, r := range cmp.Resolved {
		gone = gone || r.Fingerprint == fp
	}
	if !gone || len(cmp.New) != 0 {
		t.Fatalf("compare: resolved %+v, new %d", cmp.Resolved, len(cmp.New))
	}
}
