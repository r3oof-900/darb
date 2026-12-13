package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWhereFromTerraform: DARB-POST-001 says where its trust statement is
// written: the statement block of the data "aws_iam_policy_document" the
// role's assume_role_policy references, its file and its lines as the
// fixture has them; the finding's own location is still the role. A
// wildcard :sub is marked; a trust with :aud only lacks :sub. The change
// keeps payments/api, the service account annotated with the role, and is
// verified.
func TestWhereFromTerraform(t *testing.T) {
	t.Parallel()
	for fixture, missing := range map[string]bool{"04_wildcard_sub/vulnerable": false, "05_aud_only/vulnerable": true} {
		t.Run(fixture, func(t *testing.T) {
			t.Parallel()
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
			found := 0
			for i := range r.Findings {
				f := &r.Findings[i]
				if f.Rule != "DARB-POST-001" {
					continue
				}
				found++
				w := f.Where
				if w == nil || w.PolicyKind != "trust" || w.Policy != "aws_iam_role.payments_api.assume_role_policy" || len(w.Statements) != 1 {
					t.Fatalf("where %+v", w)
				}
				if f.Location == nil || f.Location.File != "terraform/role.tf" || f.Location.Address != "aws_iam_role.payments_api" {
					t.Errorf("finding location %+v", f.Location)
				}
				s := w.Statements[0]
				src, rerr := os.ReadFile(filepath.Join(dir, "terraform", "trust.tf")) //nolint:gosec // G304: the fixture's copy.
				if rerr != nil {
					t.Fatal(rerr)
				}
				lines := strings.Split(string(src), "\n")
				if loc := s.Location; loc == nil || loc.File != "terraform/trust.tf" || loc.Address != "data.aws_iam_policy_document.irsa_trust" ||
					loc.StartLine < 1 || loc.EndLine <= loc.StartLine || loc.EndLine > len(lines) ||
					strings.TrimSpace(lines[loc.StartLine-1]) != "statement {" || strings.TrimSpace(lines[loc.EndLine-1]) != "}" {
					t.Errorf("statement location %+v", s.Location)
				}
				if missing != (s.Missing != "") || missing == (len(s.Highlight) > 0) {
					t.Errorf("missing %q highlight %v", s.Missing, s.Highlight)
				}
				c := w.Change
				if c == nil || !c.Verified || c.Placeholder || len(c.Keeps) != 1 || c.Keeps[0] != "system:serviceaccount:payments:api" {
					t.Errorf("change %+v", c)
				}
				// The change as the file writes it: the variable as written
				// (a local), the block replaced or, for :aud only, added
				// to the statement block.
				h := s.HCL
				if h == nil || h.Replace == missing || !strings.Contains(h.Text, `variable = "${local.oidc_host}:sub"`) ||
					!strings.Contains(h.Text, `values   = ["system:serviceaccount:payments:api"]`) || h.Location == nil || h.Location.File != "terraform/trust.tf" {
					t.Errorf("hcl %+v", h)
				} else if h.Replace && !strings.HasPrefix(strings.TrimSpace(lines[h.Location.StartLine-1]), "condition {") {
					t.Errorf("hcl replaces line %d: %q", h.Location.StartLine, lines[h.Location.StartLine-1])
				}
				if !strings.Contains(s.After, `:sub": "system:serviceaccount:payments:api"`) {
					t.Errorf("after:\n%s", s.After)
				}
			}
			if found != 1 {
				t.Errorf("%d DARB-POST-001 findings, want 1", found)
			}
		})
	}
}
