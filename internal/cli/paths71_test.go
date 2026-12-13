package cli

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestInputFlagsTakeAbsolutePaths (#71): with the default root ".", an input
// named in a flag by an absolute path under the root (C:\... on Windows) is
// the same input as its relative path: the report is byte-identical (input
// paths, locations, digests, fingerprints), for every input flag.
func TestInputFlagsTakeAbsolutePaths(t *testing.T) {
	for _, tc := range []struct {
		name, scenario string
		args           []string // flags and their values, relative to the scenario; the first is named absolutely
	}{
		{"terraform", "01_classic", []string{"--terraform", "terraform", "--k8s", "k8s"}},
		{"plan", "13_module_for_each", []string{"--plan", "plan.json", "--k8s", "k8s"}},
		{"plan with its configuration", "13_module_for_each", []string{"--plan", "plan.json=terraform", "--k8s", "k8s"}},
		{"k8s", "01_classic", []string{"--k8s", "k8s", "--terraform", "terraform"}},
		{"k8s with a cluster", "01_classic", []string{"--k8s", "k8s=prod", "--terraform", "terraform"}},
		{"aws-snapshot", "14_same_names_two_accounts", []string{"--aws-snapshot", "snapshot", "--k8s", "k8s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRoot(t, tc.scenario)
			code, relative, errOut := run(t, append([]string{"scan", "--format", "json"}, tc.args...)...)
			// A plan without its configuration leaves gaps: exit 3, with findings.
			if code == ExitUsage || code == ExitInternal || findings(t, relative) == "[]" {
				t.Fatalf("relative: exit %d: %s", code, errOut)
			}
			abs := absArgs(t, root, tc.args)
			got, absolute, errOut := run(t, append([]string{"scan", "--format", "json"}, abs...)...)
			if got != code || absolute != relative {
				t.Fatalf("%v: exit %d (relative: %d) %s\nabsolute: %.800s\nrelative: %.800s", abs, got, code, errOut, absolute, relative)
			}
		})
	}
}

// TestPositionalAbsolutePaths (#71): `darb scan PATH...` with absolute paths
// under the root (two of them, or one with --root) gives the report of the
// same paths named relative to the root.
func TestPositionalAbsolutePaths(t *testing.T) {
	root := fixtureRoot(t, "01_classic")
	code, relative, errOut := run(t, "scan", "--format", "json", "terraform", "k8s")
	if code == ExitUsage || code == ExitInternal || findings(t, relative) == "[]" {
		t.Fatalf("relative: exit %d: %s", code, errOut)
	}
	tf, k8s := filepath.Join(root, "terraform"), filepath.Join(root, "k8s")
	for _, args := range [][]string{{tf, k8s}, {"--root", ".", tf, k8s}, {"--root", root, tf, "k8s"}} {
		got, absolute, stderr := run(t, append([]string{"scan", "--format", "json"}, args...)...)
		if got != code || absolute != relative {
			t.Fatalf("scan %v: exit %d (relative: %d) %s\nabsolute: %.800s\nrelative: %.800s", args, got, code, stderr, absolute, relative)
		}
	}
	// Outside the root: found where it is, with the rules and digests of
	// the same directories under the root.
	elsewhere := t.TempDir()
	if err := os.CopyFS(elsewhere, os.DirFS(root)); err != nil {
		t.Fatal(err)
	}
	got, outside, errOut := run(t, "scan", "--format", "json", filepath.Join(elsewhere, "terraform"), filepath.Join(elsewhere, "k8s"))
	if got != code || ruleIDs(t, outside) != ruleIDs(t, relative) || digests(t, outside) != digests(t, relative) {
		t.Fatalf("outside the root: exit %d (relative: %d) %s", got, code, errOut)
	}
}

// TestRemediateTakesAbsolutePaths (#71): remediate with an input named by an
// absolute path under the root prints what it prints for the relative path,
// byte for byte (both verifications and the patch), and --write writes the
// same files. finishFix, copyInputs and the rescan read the inputs as
// app.Load named them.
func TestRemediateTakesAbsolutePaths(t *testing.T) {
	for _, tc := range []struct {
		name, scenario string
		args           []string // as in TestInputFlagsTakeAbsolutePaths
	}{
		{"terraform", "01_classic", []string{"--terraform", "terraform", "--k8s", "k8s"}},
		{"k8s", "01_classic", []string{"--k8s", "k8s", "--terraform", "terraform"}},
		{"plan with its configuration", "13_module_for_each", []string{"--plan", "plan.json=terraform", "--k8s", "k8s"}},
		{"aws-snapshot", "19_secrets_manager", []string{"--aws-snapshot", "snapshot", "--k8s", "k8s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fixtureRoot(t, tc.scenario)
			fp := pathFingerprint(t, tc.args)
			code, relative, errOut := run(t, append(append([]string{"remediate"}, tc.args...), fp)...)
			if code == ExitUsage || code == ExitInternal || !strings.Contains(relative, "verified on the patched files") {
				t.Fatalf("relative: exit %d: %s%s", code, relative, errOut)
			}
			abs := absArgs(t, root, tc.args)
			got, absolute, errOut := run(t, append(append([]string{"remediate"}, abs...), fp)...)
			if got != code || absolute != relative {
				t.Fatalf("%v: exit %d (relative: %d) %s\nabsolute:\n%s\nrelative:\n%s", abs, got, code, errOut, absolute, relative)
			}
			if code != ExitOK {
				return // no verified fix: nothing for --write to write
			}
			wrote := func(args []string) map[string]string {
				dir := fixtureRoot(t, tc.scenario)
				args = slices.Clone(args)
				for i := range args {
					args[i] = strings.ReplaceAll(args[i], root, dir)
				}
				c, out, e := run(t, append(append([]string{"remediate", "--write", "--force", "--allow-revoke"}, args...), fp)...)
				if c == ExitUsage && strings.Contains(e, "no file to write") {
					return nil // a snapshot's fix is a policy document to apply
				}
				if c != ExitOK {
					t.Fatalf("--write %v: exit %d %s%s", args, c, out, e)
				}
				files := map[string]string{}
				err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
					if err == nil && !d.IsDir() {
						data, rerr := os.ReadFile(p) //nolint:gosec // G304: the test's temporary directory
						rel, _ := filepath.Rel(dir, p)
						files[filepath.ToSlash(rel)] = string(data)
						return rerr
					}
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				return files
			}
			if a, r := wrote(abs), wrote(tc.args); !maps.Equal(a, r) {
				t.Fatalf("%v: --write wrote other files than with the relative path", abs)
			}
		})
	}
}

// fixturesDir: the fixtures by an absolute path (the tests below change the
// current directory).
var fixturesDir, _ = filepath.Abs(fixtures)

// fixtureRoot copies a scenario's vulnerable variant into a temporary
// directory and makes it the current directory: the root is ".", as in #71.
func fixtureRoot(t *testing.T, scenario string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS(filepath.Join(fixturesDir, scenario, "vulnerable"))); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	return root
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
