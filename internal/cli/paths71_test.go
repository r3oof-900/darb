package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestInputFlagsTakeAbsolutePaths (#71): an input named in a flag by an
// absolute path, with the default root ".", is read as it is, not joined to
// the root. Each scan gives the exit code, findings and input digests of the
// same scan with the inputs named relative to their root; a location names a
// file by the path given. On Windows the paths have a drive letter (C:\...).
func TestInputFlagsTakeAbsolutePaths(t *testing.T) {
	for _, tc := range []struct {
		name, scenario string
		args           []string // flags and their values, relative to the scenario
	}{
		{"terraform", "01_classic", []string{"--terraform", "terraform", "--k8s", "k8s"}},
		{"plan", "13_module_for_each", []string{"--plan", "plan.json", "--k8s", "k8s"}},
		{"plan with its configuration", "13_module_for_each", []string{"--plan", "plan.json=terraform", "--k8s", "k8s"}},
		{"k8s with a cluster", "01_classic", []string{"--terraform", "terraform", "--k8s", "k8s=prod"}},
		{"aws-snapshot", "14_same_names_two_accounts", []string{"--aws-snapshot", "snapshot", "--k8s", "k8s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.CopyFS(root, os.DirFS(fixtures+tc.scenario+"/vulnerable")); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(root, "darb.yaml")
			code, relative, errOut := run(t, append([]string{"scan", "--root", root, "--config", config, "--format", "json"}, tc.args...)...)
			// A plan without its configuration leaves gaps: exit 3, with findings.
			if code == ExitUsage || code == ExitInternal || findings(t, relative) == "[]" {
				t.Fatalf("relative: exit %d: %s", code, errOut)
			}
			// The same inputs by absolute paths: each part of a value that
			// names a file or directory under the root (not a cluster name).
			abs := []string{"scan", "--config", config, "--format", "json"}
			for i, a := range tc.args {
				if i%2 == 1 {
					parts := strings.Split(a, "=")
					for j, p := range parts {
						if _, err := os.Stat(filepath.Join(root, p)); err == nil {
							parts[j] = filepath.Join(root, filepath.FromSlash(p))
						}
					}
					a = strings.Join(parts, "=")
					if runtime.GOOS == "windows" && !strings.Contains(a, `:\`) {
						t.Fatalf("not an absolute path with a drive letter: %s", a)
					}
				}
				abs = append(abs, a)
			}
			got, absolute, errOut := run(t, abs...)
			if got != code {
				t.Fatalf("%v: exit %d (relative: %d): %s", abs[5:], got, code, errOut)
			}
			named := strings.ReplaceAll(findings(t, absolute), `"`+filepath.ToSlash(root)+"/", `"`)
			if named != findings(t, relative) {
				t.Fatalf("%v: other findings than relative\nabsolute: %.800s\nrelative: %.800s", abs[5:], named, findings(t, relative))
			}
			if a, r := digests(t, absolute), digests(t, relative); a != r {
				t.Fatalf("%v: input digests %s, relative %s", abs[5:], a, r)
			}
		})
	}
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
