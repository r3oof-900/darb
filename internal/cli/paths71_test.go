package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestInputFlagsTakeAbsolutePaths (#71): with the default root ".", an input
// named in a flag by an absolute path under the root (C:\... on Windows) is
// the same input as its relative path. For --terraform and --plan the report
// is byte-identical (paths, digests, fingerprints); --k8s and --aws-snapshot
// name a location by the path given (item 46), with the same findings and
// digests otherwise.
func TestInputFlagsTakeAbsolutePaths(t *testing.T) {
	for _, tc := range []struct {
		name, scenario string
		args           []string // flags and their values, relative to the scenario; the first is named absolutely
		identical      bool
	}{
		{"terraform", "01_classic", []string{"--terraform", "terraform", "--k8s", "k8s"}, true},
		{"plan", "13_module_for_each", []string{"--plan", "plan.json", "--k8s", "k8s"}, true},
		{"plan with its configuration", "13_module_for_each", []string{"--plan", "plan.json=terraform", "--k8s", "k8s"}, true},
		{"k8s", "01_classic", []string{"--k8s", "k8s", "--terraform", "terraform"}, false},
		{"k8s with a cluster", "01_classic", []string{"--k8s", "k8s=prod", "--terraform", "terraform"}, false},
		{"aws-snapshot", "14_same_names_two_accounts", []string{"--aws-snapshot", "snapshot", "--k8s", "k8s"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.CopyFS(root, os.DirFS(fixtures+tc.scenario+"/vulnerable")); err != nil {
				t.Fatal(err)
			}
			t.Chdir(root) // the root is ".", as in #71
			code, relative, errOut := run(t, append([]string{"scan", "--format", "json"}, tc.args...)...)
			// A plan without its configuration leaves gaps: exit 3, with findings.
			if code == ExitUsage || code == ExitInternal || findings(t, relative) == "[]" {
				t.Fatalf("relative: exit %d: %s", code, errOut)
			}
			abs := absArgs(t, root, tc.args)
			got, absolute, errOut := run(t, append([]string{"scan", "--format", "json"}, abs...)...)
			if got != code {
				t.Fatalf("%v: exit %d (relative: %d): %s", abs, got, code, errOut)
			}
			if tc.identical {
				if absolute != relative {
					t.Fatalf("%v: the report differs from the relative one\nabsolute: %.800s\nrelative: %.800s", abs, absolute, relative)
				}
				return
			}
			named := strings.ReplaceAll(findings(t, absolute), `"`+filepath.ToSlash(root)+"/", `"`)
			if named != findings(t, relative) {
				t.Fatalf("%v: other findings than relative\nabsolute: %.800s\nrelative: %.800s", abs, named, findings(t, relative))
			}
			if a, r := digests(t, absolute), digests(t, relative); a != r {
				t.Fatalf("%v: input digests %s, relative %s", abs, a, r)
			}
		})
	}
}

// TestTerraformOutsideTheRoot (#71): a Terraform directory named by an
// absolute path outside the root is read where it is, with the rules and
// digests of the same directory under the root; a plan outside the root
// stays refused, and a plan's configuration outside it is not read.
func TestTerraformOutsideTheRoot(t *testing.T) {
	elsewhere := t.TempDir()
	if err := os.CopyFS(elsewhere, os.DirFS(fixtures+"13_module_for_each/vulnerable")); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS(elsewhere)); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	code, relative, errOut := run(t, "scan", "--format", "json", "--terraform", "terraform", "--k8s", "k8s")
	if code == ExitUsage || code == ExitInternal || findings(t, relative) == "[]" {
		t.Fatalf("relative: exit %d: %s", code, errOut)
	}
	got, absolute, errOut := run(t, "scan", "--format", "json", "--terraform", filepath.Join(elsewhere, "terraform"), "--k8s", "k8s")
	if got != code {
		t.Fatalf("outside the root: exit %d (relative: %d): %s", got, code, errOut)
	}
	if a, r := ruleIDs(t, absolute), ruleIDs(t, relative); a != r {
		t.Fatalf("outside the root: rules %s, relative %s", a, r)
	}
	if a, r := digests(t, absolute), digests(t, relative); a != r {
		t.Fatalf("outside the root: input digests %s, relative %s", a, r)
	}
	code, _, errOut = run(t, "scan", "--format", "json", "--plan", filepath.Join(elsewhere, "plan.json"))
	if code != ExitIncomplete || !strings.Contains(errOut, "outside the scan root") {
		t.Fatalf("a plan outside the root: exit %d: %s", code, errOut)
	}
	_, report, errOut := run(t, "scan", "--format", "json", "--plan", "plan.json="+filepath.Join(elsewhere, "terraform"))
	if !strings.Contains(report, "module directory is outside the scan root; not read") {
		t.Fatalf("a plan's configuration outside the root was read: %s %.800s", errOut, report)
	}
}

// absArgs: args with each part of the first flag's value that names a file
// or directory under root (not a cluster name) as its absolute path.
func absArgs(t *testing.T, root string, args []string) []string {
	t.Helper()
	out := slices.Clone(args)
	parts := strings.Split(out[1], "=")
	for j, p := range parts {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			parts[j] = filepath.Join(root, filepath.FromSlash(p))
		}
	}
	out[1] = strings.Join(parts, "=")
	if runtime.GOOS == "windows" && !strings.Contains(out[1], `:\`) {
		t.Fatalf("not an absolute path with a drive letter: %s", out[1])
	}
	return out
}

// digests: the digests of a JSON report's inputs, in order.
func digests(t *testing.T, report string) string {
	t.Helper()
	var r struct {
		Inputs []struct {
			Digest string `json:"digest"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal([]byte(report), &r); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, in := range r.Inputs {
		out = append(out, in.Digest)
	}
	return strings.Join(out, ",")
}

// ruleIDs: the rule of each finding of a JSON report, sorted.
func ruleIDs(t *testing.T, report string) string {
	t.Helper()
	var r struct {
		Findings []struct {
			Rule string `json:"rule"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(report), &r); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Rule)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}
