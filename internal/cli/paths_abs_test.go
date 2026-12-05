package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Item 6: a file or directory named in a flag (--config, --aws-snapshot,
// --baseline, --ignore, and --k8s as DIR or DIR=CLUSTER, item 46) may be
// anywhere: an absolute path outside the root works (on Windows, one with a
// drive letter: the live tests' "GetFileAttributesEx C:Users" and "walk
// .\C:\...\k8s"), as a path relative to the root does. Item 13: a symlink
// to a snapshot bundle is followed.
func TestNamedPathsOutsideTheRoot(t *testing.T) {
	fixture, err := filepath.Abs(fixtures + "14_same_names_two_accounts/vulnerable")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir() // the scan root: the K8s manifests only
	if err = os.CopyFS(filepath.Join(root, "k8s"), os.DirFS(filepath.Join(fixture, "k8s"))); err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir() // everything named by a flag, outside the root
	if err = os.CopyFS(filepath.Join(elsewhere, "snapshot"), os.DirFS(filepath.Join(fixture, "snapshot"))); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) string {
		p := filepath.Join(elsewhere, name)
		if werr := os.WriteFile(p, []byte(text), 0o600); werr != nil { //nolint:gosec // G703: a file of the test's own temporary directory
			t.Fatal(werr)
		}
		return p
	}
	cfg, err := os.ReadFile(filepath.Join(fixture, "darb.yaml")) //nolint:gosec // G304: a fixture of this repository
	if err != nil {
		t.Fatal(err)
	}
	config, ignore := write("darb.yaml", string(cfg)), write("ignore.yaml", "suppressions: []\n")
	snapshot := filepath.Join(elsewhere, "snapshot")
	if runtime.GOOS == "windows" && !strings.Contains(snapshot, `:\`) {
		t.Fatalf("not an absolute path with a drive letter: %s", snapshot)
	}
	args := []string{"scan", "--root", root, "--config", config, "--ignore", ignore, "--aws-snapshot", snapshot, "--k8s", "k8s", "--format", "json"}
	code, first, errOut := run(t, args...)
	if code != ExitOK || findings(t, first) == "[]" { // scenario 14's paths are medium: below --fail-on high
		t.Fatalf("exit %d: %s", code, errOut)
	}
	baseline := write("baseline.json", first)
	code, again, errOut := run(t, append(args, "--baseline", baseline)...)
	if code != ExitOK || !strings.Contains(again, `"unchanged"`) {
		t.Fatalf("with an absolute --baseline: exit %d %s", code, errOut)
	}
	// The same scan with the bundle and config under the root, relative.
	if err := os.CopyFS(filepath.Join(root, "snapshot"), os.DirFS(snapshot)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "darb.yaml"), cfg, 0o600); err != nil { //nolint:gosec // G703: the test's own temporary directory
		t.Fatal(err)
	}
	_, relative, _ := run(t, "scan", "--root", root, "--aws-snapshot", "snapshot", "--k8s", "k8s", "--format", "json")
	if findings(t, first) != findings(t, relative) {
		t.Fatal("named by an absolute path, the bundle gives other findings than under the root")
	}
	// Item 46: the manifests named by an absolute path outside the root, as
	// DIR and as DIR=CLUSTER, give the same findings; a location names the
	// manifest by the path given.
	manifests := filepath.Join(elsewhere, "k8s")
	if err := os.CopyFS(manifests, os.DirFS(filepath.Join(root, "k8s"))); err != nil {
		t.Fatal(err)
	}
	for _, k8s := range []string{manifests, manifests + "=prod"} {
		got, abs, stderr := run(t, "scan", "--root", root, "--aws-snapshot", "snapshot", "--k8s", k8s, "--format", "json")
		named := strings.ReplaceAll(findings(t, abs), `"file": "`+filepath.ToSlash(manifests)+"/", `"file": "k8s/`)
		if got != ExitOK || named != findings(t, relative) {
			t.Fatalf("--k8s %s: exit %d %s", k8s, got, stderr)
		}
	}
	link := filepath.Join(root, "linked")
	if err := os.Symlink(snapshot, link); err != nil {
		t.Logf("no symlink here (%v): the symlinked bundle is not checked", err)
		return
	}
	code, linked, errOut := run(t, "scan", "--root", root, "--aws-snapshot", "linked", "--k8s", "k8s", "--format", "json")
	if code != ExitOK || findings(t, linked) != findings(t, relative) {
		t.Fatalf("a symlinked bundle: exit %d %s", code, errOut)
	}
}

// findings: the findings of a JSON report, as JSON.
func findings(t *testing.T, report string) string {
	t.Helper()
	var r struct {
		Findings json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(report), &r); err != nil {
		t.Fatal(err)
	}
	return string(r.Findings)
}
