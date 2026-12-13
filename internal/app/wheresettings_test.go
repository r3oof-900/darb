package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

// ruleWhere scans a fixture's copy and returns the first finding of rule.
func ruleWhere(t *testing.T, fixture, rule string) (string, *schema.Finding) {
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
	for i := range r.Findings {
		if r.Findings[i].Rule == rule {
			if r.Findings[i].Where == nil {
				t.Fatalf("%s: no where", rule)
			}
			return dir, &r.Findings[i]
		}
	}
	t.Fatalf("no %s finding in %s", rule, fixture)
	return "", nil
}

// lineOf: line n (from 1) of a fixture file, trimmed.
func lineOf(t *testing.T, dir string, l *schema.Location) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(l.File))) //nolint:gosec // G304: the fixture's copy.
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(strings.Split(string(b), "\n")[l.StartLine-1])
}

// TestWhereSettingLines: each setting's location is the line that writes
// it, in the block that has it (the launch template's http_tokens, not
// the node group's block; the public access block's
// restrict_public_buckets, not the bucket's), and after is that line with
// the value the rule passes with.
func TestWhereSettingLines(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		fixture, rule, name, line, address, after string
		block                                     bool
	}{
		{"09_hostnetwork_imds/vulnerable", "DARB-POST-002", "http_tokens", `http_tokens                 = "optional"`, "aws_launch_template.nodes", `http_tokens = "required"`, false},
		{"12_public_bucket/vulnerable", "DARB-POST-005", "restrict_public_buckets", "restrict_public_buckets = false", "aws_s3_bucket_public_access_block.marketing_leads", "restrict_public_buckets = true", false},
		{"37_public_access/vulnerable", "DARB-POST-010", "block_public_acls", "", "", "block_public_acls = true", true},
	} {
		dir, f := ruleWhere(t, c.fixture, c.rule)
		var s *schema.WhereSetting
		for i := range f.Where.Settings {
			if f.Where.Settings[i].Name == c.name {
				s = &f.Where.Settings[i]
			}
		}
		if s == nil || s.After != c.after || s.Lang != "hcl" || (s.Block != nil) != c.block {
			t.Errorf("%s: setting %+v", c.rule, s)
			continue
		}
		if s.Location == nil {
			t.Errorf("%s: no location", c.rule)
			continue
		}
		if got := lineOf(t, dir, s.Location); !strings.HasPrefix(got, c.name) || (c.line != "" && got != c.line) {
			t.Errorf("%s: line %q", c.rule, got)
		}
		if c.address != "" && s.Location.Address != c.address {
			t.Errorf("%s: address %q", c.rule, s.Location.Address)
		}
	}
}

// TestWhereSettingDefault: a setting no file writes has no location, says
// the default it took, and goes in its block (KMS key rotation).
func TestWhereSettingDefault(t *testing.T) {
	t.Parallel()
	_, f := ruleWhere(t, "01b_classic_intended/fixed", "DARB-POST-006")
	s := f.Where.Settings[0]
	if s.Location != nil || s.Default != "terraform.aws_kms_key.enable_key_rotation" || s.Block == nil || s.After != "enable_key_rotation = true" {
		t.Errorf("%+v", s)
	}
}

// TestWhereKubernetes: a pod spec setting points to its object (never a
// field line the input does not keep), the YAML nests it under the kind's
// pod spec, and the RBAC grants that give the account its permissions
// are named with their bindings; a namespace without a default deny gets
// the NetworkPolicy as a new object.
func TestWhereKubernetes(t *testing.T) {
	t.Parallel()
	dir, f := ruleWhere(t, "04b_create_pods_wildcard/vulnerable", "DARB-POST-004")
	s := f.Where.Settings[0]
	if s.Name != "automountServiceAccountToken" || s.Location != nil || s.Default == "" || s.Block == nil || s.Lang != "yaml" ||
		s.After != "spec:\n  template:\n    spec:\n      automountServiceAccountToken: false" {
		t.Errorf("setting %+v", s)
	}
	if got := lineOf(t, dir, s.Block); got != "kind: Deployment" && !strings.HasPrefix(got, "apiVersion:") {
		t.Errorf("block line %q", got)
	}
	if len(f.Where.RBAC) == 0 || f.Where.RBAC[0].RoleName == "" || f.Where.RBAC[0].Location == nil {
		t.Errorf("rbac %+v", f.Where.RBAC)
	}
	_, f = ruleWhere(t, "01_classic/vulnerable", "DARB-POST-007")
	s = f.Where.Settings[0]
	if s.Name != "NetworkPolicy" || !strings.Contains(s.After, "namespace: "+f.Where.Resource) || !strings.Contains(s.After, "podSelector: {}") {
		t.Errorf("networkpolicy %+v", s)
	}
}

// TestWhereBroadAndRoot: the broad grant's statement with its Resource
// line marked and the entry that reaches it; the root user's active key
// with its dates and where to see it in an account.
func TestWhereBroadAndRoot(t *testing.T) {
	t.Parallel()
	_, f := ruleWhere(t, "01_classic/vulnerable", "DARB-POST-008")
	w := f.Where
	if len(w.Statements) == 0 || len(w.Reach) == 0 {
		t.Fatalf("%+v", w)
	}
	st := w.Statements[0]
	lines := strings.Split(st.JSON, "\n")
	if st.Scope != "resource" || len(st.Highlight) == 0 || !strings.Contains(lines[st.Highlight[0]-1], `"Resource"`) || len(st.Actions) == 0 {
		t.Errorf("statement %+v", st)
	}
	_, f = ruleWhere(t, "29_credential_leak/root_key", "DARB-POST-009")
	s := f.Where.Settings[0]
	if s.Value != "active" || s.Created == "" || len(s.Console) == 0 || len(s.ReadCommands) == 0 || s.Location != nil {
		t.Errorf("root key %+v", s)
	}
}

// TestWhereOtherPaths: DARB-PATH-002 and 003 say where each step is
// written too, and the step the fix cuts.
func TestWhereOtherPaths(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ fixture, rule, kind string }{
		{"07_passrole_lambda/vulnerable", "DARB-PATH-002", "CAN_ESCALATE[iam:passrole:lambda]"},
		{"12_public_bucket/vulnerable", "DARB-PATH-003", "CAN_READ"},
	} {
		_, f := ruleWhere(t, c.fixture, c.rule)
		cut, kind := false, false
		for i := range f.Where.Steps {
			cut = cut || f.Where.Steps[i].Cut != nil
			kind = kind || f.Where.Steps[i].Kind == c.kind
		}
		if !cut || !kind {
			t.Errorf("%s: steps %v", c.rule, stepKinds(f.Where))
		}
	}
}
