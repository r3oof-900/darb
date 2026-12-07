package exportrun

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/r3oof-900/darb/internal/export"
)

// The documents of the two steps, as darb read them (before/), and the
// same documents as an account returns them: other key order, scalars
// for lists, no Version. darb_norm must find them equal.
const (
	before1  = `{"Statement":[{"Action":["s3:GetObject","s3:PutObject"],"Effect":"Allow","Resource":["*"]}],"Version":"2012-10-17"}`
	account1 = `{"Statement":{"Resource":"*","Effect":"Allow","Action":["s3:PutObject","s3:GetObject"]}}`
	before2  = `{"Statement":[{"Action":["kms:Decrypt"],"Effect":"Allow","Resource":["*"]}],"Version":"2012-10-17"}`
	account2 = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kms:Decrypt","Resource":"*"}]}`
	after    = `{"Statement":[{"Action":["s3:GetObject"],"Effect":"Allow","Resource":["arn:aws:s3:::reports-bucket/*"]}],"Version":"2012-10-17"}`
	changed  = `{"Statement":[{"Action":"*","Effect":"Allow","Resource":"*"}]}`
)

// input: a verified snapshot fix of two inline policies, with the given
// names (synthetic; 111122223333 is the fixtures' account).
func input(profile, role, rolePolicy, user, userPolicy string) *export.Input {
	return &export.Input{
		Finding: export.Finding{Rule: "PATH-001", Title: "t", Fingerprint: "a1b2c3d4e5f60718", Severity: "high"},
		Fix: export.Fix{
			Strategy: "root-cause", VerifiedInMemory: true, VerifiedOnFiles: true,
			Changes: []export.Change{{Kind: "narrow"}},
			Policies: []export.Policy{
				{OwnerKind: "role", OwnerName: role, Account: "111122223333", Name: rolePolicy, Before: before1, After: after},
				{OwnerKind: "user", OwnerName: user, Account: "111122223333", Name: userPolicy, Before: before2, After: after},
			},
		},
		Source: export.Source{Label: "snapshot", Collected: time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC), Profile: profile, Region: "us-east-1"},
	}
}

func realistic() *export.Input {
	return input("audit-admin", "ci-runner", "reports-access", "report-bot", "decrypt")
}

func malicious() *export.Input {
	return input("p'; id; '", `ci'; rm -rf ~; echo '`, "$(touch pwned)`touch pwned`\"x\";\n--policy-name=other; touch pwned",
		"--flag", "a\nb'c\"d`e$f;g h\\i ```j")
}

// fakeAWS records each call (its arguments, NUL-separated) in $CALLS/<n>
// and, for a get-*-policy, prints $DOCS/<k> for the k-th read; it fails
// that read when $DOCS/<k>.fail exists. Builtins only: PATH holds nothing
// but the tools the test links.
const fakeAWS = `set -u
n=0
while [ -e "$CALLS/$n" ]; do n=$((n+1)); done
printf '%s\0' "$@" > "$CALLS/$n"
case "${2-}" in
get-*-policy)
  k=0
  while [ -e "$READS/$k" ]; do k=$((k+1)); done
  : > "$READS/$k"
  if [ -e "$DOCS/$k.fail" ]; then echo 'An error occurred (AccessDenied)' >&2; exit 254; fi
  printf '%s\n' "$(<"$DOCS/$k")"
  ;;
esac
`

type run struct {
	code   int
	stderr string
	calls  [][]string
	files  []export.File
}

// runScript exports in, writes the files, and runs aws.sh with bash, a
// PATH of the fake aws, touch (so a name that ran as a command would leave
// a file "pwned") and links to the given tools only, and the k-th read
// returning docs[k] (failing with fail[k]).
func runScript(t *testing.T, in *export.Input, tools, docs []string, fail map[int]bool) run {
	t.Helper()
	bash := need(t, "bash")
	files, err := export.Build(in)
	must(t, err)
	root := t.TempDir()
	dir, bin, calls, reads, docDir := filepath.Join(root, "export"), filepath.Join(root, "bin"),
		filepath.Join(root, "calls"), filepath.Join(root, "reads"), filepath.Join(root, "docs")
	for _, d := range []string{dir, bin, calls, reads, docDir} {
		must(t, os.MkdirAll(d, 0o700))
	}
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f.Path))
		must(t, os.MkdirAll(filepath.Dir(p), 0o700))
		must(t, os.WriteFile(p, f.Data, 0o600))
	}
	for k, d := range docs {
		name := filepath.Join(docDir, strconv.Itoa(k))
		if fail[k] {
			name += ".fail"
		}
		must(t, os.WriteFile(name, []byte(d), 0o600))
	}
	must(t, os.WriteFile(filepath.Join(bin, "aws"), []byte("#!"+bash+"\n"+fakeAWS), 0o700)) //nolint:gosec // G306: the fake must be executable
	for _, tool := range append([]string{"touch"}, tools...) {
		must(t, os.Symlink(need(t, tool), filepath.Join(bin, tool)))
	}
	cmd := exec.CommandContext(t.Context(), bash, filepath.Join(dir, "aws.sh")) //nolint:gosec // G204: bash from PATH, a script this test wrote
	cmd.Dir = root
	cmd.Env = []string{"PATH=" + bin, "CALLS=" + calls, "READS=" + reads, "DOCS=" + docDir, "LC_ALL=C"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	r := run{files: files}
	if runErr := cmd.Run(); runErr != nil {
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) {
			t.Fatal(runErr)
		}
		r.code = ee.ExitCode()
	}
	r.stderr = stderr.String()
	r.calls = recorded(t, calls)
	for _, d := range []string{dir, root} {
		if _, statErr := os.Stat(filepath.Join(d, "pwned")); statErr == nil {
			t.Errorf("a name ran as a command: %s/pwned exists", d)
		}
	}
	return r
}

// recorded: the fake's calls, in order, each with "aws" first.
func recorded(t *testing.T, dir string) [][]string {
	t.Helper()
	var out [][]string
	for n := 0; ; n++ {
		data, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(n))) //nolint:gosec // G304: a file of this test's temp dir
		if os.IsNotExist(err) {
			return out
		}
		must(t, err)
		out = append(out, append([]string{"aws"}, strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")...))
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// need: a program's path. Without it the test is skipped, unless
// DARB_REQUIRE_SHELL is set (CI on Linux and macOS): then it fails, so the
// test cannot be skipped there unseen.
func need(t *testing.T, prog string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("runs aws.sh with bash on Linux and macOS")
	}
	p, err := exec.LookPath(prog)
	if err != nil {
		if os.Getenv("DARB_REQUIRE_SHELL") != "" {
			t.Fatalf("%s is not installed and DARB_REQUIRE_SHELL is set: %v", prog, err)
		}
		t.Skipf("%s is not installed", prog)
	}
	return p
}

// want: the calls of the first `steps` steps, as the fake records them:
// each read and change, except the last step's change unless putLast.
func want(in *export.Input, files []export.File, steps int, putLast bool) [][]string {
	var policies []string
	for _, f := range files {
		if path.Dir(f.Path) == "policies" {
			policies = append(policies, f.Path)
		}
	}
	var out [][]string
	for i := range steps {
		p := in.Fix.Policies[i]
		k := p.OwnerKind
		prof, owner, name := "--profile="+in.Source.Profile, "--"+k+"-name="+p.OwnerName, "--policy-name="+p.Name
		out = append(out, []string{"aws", "iam", "get-" + k + "-policy", prof, owner, name, "--query=PolicyDocument", "--output=json"})
		if i < steps-1 || putLast {
			out = append(out, []string{"aws", "iam", "put-" + k + "-policy", prof, owner, name, "--policy-document=file://" + policies[i]})
		}
	}
	return out
}

var tools = []string{"jq", "diff", "dirname"}

func TestRunAWSScript(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		in     *export.Input
		tools  []string
		docs   []string
		fail   map[int]bool
		ok     bool
		calls  func(*export.Input, []export.File) [][]string
		stderr string
	}{
		// (a) Each document matches before/: both changes run.
		"matches": {
			in: realistic(), tools: tools, docs: []string{account1, account2}, ok: true,
			calls: func(in *export.Input, f []export.File) [][]string { return want(in, f, 2, true) },
		},
		// (b) Step 1's document differs: it stops; no change.
		"differs": {
			in: realistic(), tools: tools, docs: []string{changed, account2},
			calls:  func(in *export.Input, f []export.File) [][]string { return want(in, f, 1, false) },
			stderr: "differs from before/01-role-ci-runner-reports-access.json",
		},
		// (b) Step 2's differs: step 1 changed, step 2 did not.
		"step 2 differs": {
			in: realistic(), tools: tools, docs: []string{account1, changed},
			calls:  func(in *export.Input, f []export.File) [][]string { return want(in, f, 2, false) },
			stderr: "differs from before/02-user-report-bot-decrypt.json",
		},
		// (c) No jq: it stops before calling aws at all.
		"no jq": {
			in: realistic(), tools: []string{"diff", "dirname"}, docs: []string{account1, account2},
			calls:  func(*export.Input, []export.File) [][]string { return nil },
			stderr: "jq is not installed",
		},
		"no diff": {
			in: realistic(), tools: []string{"jq", "dirname"}, docs: []string{account1, account2},
			calls:  func(*export.Input, []export.File) [][]string { return nil },
			stderr: "diff is not installed",
		},
		// (d) The read fails: it stops; no change.
		"read fails": {
			in: realistic(), tools: tools, docs: []string{"", account2}, fail: map[int]bool{0: true},
			calls:  func(in *export.Input, f []export.File) [][]string { return want(in, f, 1, false) },
			stderr: "AccessDenied",
		},
		// The read returns nothing, null, or not an object: it stops.
		"read is empty": {
			in: realistic(), tools: tools, docs: []string{"", account2},
			calls:  func(in *export.Input, f []export.File) [][]string { return want(in, f, 1, false) },
			stderr: "returned no document",
		},
		"read is null": {
			in: realistic(), tools: tools, docs: []string{"null", account2},
			calls: func(in *export.Input, f []export.File) [][]string { return want(in, f, 1, false) },
		},
		"read is not JSON": {
			in: realistic(), tools: tools, docs: []string{"<html>", account2},
			calls: func(in *export.Input, f []export.File) [][]string { return want(in, f, 1, false) },
		},
		// (e) Malicious names: each call holds them byte for byte.
		"malicious names": {
			in: malicious(), tools: tools, docs: []string{account1, account2}, ok: true,
			calls: func(in *export.Input, f []export.File) [][]string { return want(in, f, 2, true) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := runScript(t, c.in, c.tools, c.docs, c.fail)
			if (r.code == 0) != c.ok {
				t.Errorf("exit %d, want success %v; stderr:\n%s", r.code, c.ok, r.stderr)
			}
			if w := c.calls(c.in, r.files); !slices.EqualFunc(r.calls, w, slices.Equal) {
				t.Errorf("aws was called\n%s\nwant\n%s\nstderr:\n%s", show(r.calls), show(w), r.stderr)
			}
			if !strings.Contains(r.stderr, c.stderr) {
				t.Errorf("stderr lacks %q:\n%s", c.stderr, r.stderr)
			}
		})
	}
}

func show(calls [][]string) string {
	var b strings.Builder
	for _, c := range calls {
		fmt.Fprintf(&b, "  %q\n", c)
	}
	return b.String()
}
