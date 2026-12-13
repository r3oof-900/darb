package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

// pathWhere scans a fixture's copy and returns its DARB-PATH-001 findings.
func pathWhere(t *testing.T, fixture string) (string, []schema.Finding) {
	t.Helper()
	dir := copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", filepath.FromSlash(fixture)))
	in := scansFor(t, dir)["normalized.golden.json"]
	l, err := Load(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Analyze(l, in.Config, DefaultFailOn)
	if err != nil {
		t.Fatal(err)
	}
	r := Report(a, in.Config, DefaultFailOn)
	var out []schema.Finding
	for i := range r.Findings {
		if r.Findings[i].Rule == "DARB-PATH-001" {
			out = append(out, r.Findings[i])
		}
	}
	if len(out) == 0 {
		t.Fatal("no DARB-PATH-001 finding")
	}
	return dir, out
}

func stepKinds(w *schema.Where) []string {
	var out []string
	for i := range w.Steps {
		out = append(out, w.Steps[i].Kind)
	}
	return out
}

// TestPathWhereTerraform: the entry point is the LoadBalancer Service,
// where it is defined; each step of the classic path says where it is
// written, as the fixture's files have it: where the workload's and the
// service account's objects start, the trust statement block, the jsonencode'd
// statements' own lines; the KMS key's default policy is written nowhere
// and has no location. The fix cuts the decrypt, and those who use the
// role are named.
func TestPathWhereTerraform(t *testing.T) {
	t.Parallel()
	dir, fs := pathWhere(t, "01_classic/vulnerable")
	w := fs[0].Where
	if w == nil || w.Start != "exposed:Service/LoadBalancer" {
		t.Fatalf("where %+v", w)
	}
	if got, want := stepKinds(w), []string{"RUNS_AS", "ASSUMES", "CAN_READ", "CAN_DECRYPT", "PROTECTS"}; !slices.Equal(got, want) {
		t.Fatalf("steps %v, want %v", got, want)
	}
	read := func(name string) []string {
		src, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))) //nolint:gosec // G304: the fixture's copy.
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(string(src), "\n")
	}
	line := func(l *schema.Location) string {
		if l == nil || l.StartLine < 1 {
			t.Fatalf("location %+v", l)
		}
		return read(l.File)[l.StartLine-1]
	}
	if len(w.Exposures) != 1 {
		t.Fatalf("exposures %+v", w.Exposures)
	}
	if x := w.Exposures[0]; x.Via != "Service/LoadBalancer" || x.Location.Address != "Service/payments/api" || read(x.Location.File)[x.Location.StartLine] != "kind: Service" || len(x.ReadCommands) != 0 {
		t.Errorf("exposure %+v", x)
	}
	if s := w.Steps[0]; s.Location.Address != "Deployment/payments/api" || line(s.Location) != "apiVersion: apps/v1" || read(s.Location.File)[s.Location.StartLine] != "kind: Deployment" {
		t.Errorf("RUNS_AS at %+v", s.Location)
	}
	assume := w.Steps[1]
	if assume.Location.Address != "ServiceAccount/payments/api" || read(assume.Location.File)[assume.Location.StartLine] != "kind: ServiceAccount" || len(assume.Statements) != 1 {
		t.Errorf("ASSUMES %+v", assume)
	}
	if st := assume.Statements[0]; st.PolicyKind != "trust" || st.Location == nil || st.Location.Address != "data.aws_iam_policy_document.irsa_trust" ||
		strings.TrimSpace(line(st.Location)) != "statement {" {
		t.Errorf("trust statement %+v", st)
	}
	for i, sid := range map[int]string{2: "ReadCustomerData", 3: "DecryptAnything"} {
		st := w.Steps[i].Statements[0]
		if st.Sid != sid || st.PolicyKind != "identity" || !strings.Contains(line(st.Location), `Sid = "`+sid+`"`) || len(st.Highlight) != 1 {
			t.Errorf("step %d statement %+v", i, st)
		}
	}
	decrypt := w.Steps[3]
	if len(decrypt.Statements) != 2 {
		t.Fatalf("decrypt statements %+v", decrypt.Statements)
	}
	if key := decrypt.Statements[1]; key.Default == "" || key.Location != nil || key.PolicyKind != "resource" {
		t.Errorf("default key policy %+v", key)
	}
	c := decrypt.Cut
	if c == nil || c.Side != "identity" || c.Kind != "narrow" || !slices.Equal(c.Statements, []int{0}) || !slices.Equal(c.Actions, []string{"kms:Decrypt"}) || len(c.Users) != 2 {
		t.Errorf("cut %+v", c)
	}
	for i, s := range w.Steps {
		if i != 3 && s.Cut != nil {
			t.Errorf("step %d cut %+v", i, s.Cut)
		}
	}
	if p := w.Steps[4]; p.Location != nil || len(p.Statements) != 0 || len(p.ReadCommands) != 0 {
		t.Errorf("PROTECTS from files %+v", p)
	}
}

// TestPathWhereSnapshot: a path read from an account has no lines; each
// statement names its Console page and a read-only command of its own
// policy, in the key's region.
func TestPathWhereSnapshot(t *testing.T) {
	t.Parallel()
	_, fs := pathWhere(t, "19_secrets_manager/vulnerable")
	w := fs[0].Where
	if got, want := stepKinds(w), []string{"RUNS_AS", "ASSUMES", "CAN_READ", "CAN_DECRYPT", "PROTECTS"}; !slices.Equal(got, want) {
		t.Fatalf("steps %v, want %v", got, want)
	}
	cmds := map[string]string{}
	for _, s := range w.Steps {
		for _, st := range s.Statements {
			if st.Location != nil || len(st.Console) == 0 || len(st.ReadCommands) != 1 {
				t.Errorf("statement %s %+v", st.Policy, st)
				continue
			}
			cmds[st.ReadCommands[0][2]] = strings.Join(st.ReadCommands[0], " ")
		}
	}
	for verb, want := range map[string]string{
		"get-role":        "aws iam get-role --role-name payments-api --query Role.AssumeRolePolicyDocument",
		"get-role-policy": "aws iam get-role-policy --role-name payments-api --policy-name app",
		"get-key-policy":  "--policy-name default --region us-east-1",
	} {
		if !strings.Contains(cmds[verb], want) {
			t.Errorf("%s: %q, want %q", verb, cmds[verb], want)
		}
	}
	p := w.Steps[4]
	if len(p.ReadCommands) != 1 || strings.Join(p.ReadCommands[0][:3], " ") != "aws secretsmanager describe-secret" || !slices.Contains(p.ReadCommands[0], "us-east-1") {
		t.Errorf("PROTECTS %+v", p.ReadCommands)
	}
}
