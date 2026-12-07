package app

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/remediate"
	"github.com/r3oof-900/darb/internal/rules"
)

// Item 44 (wording, review of item 45): a narrow step says "stop granting
// ... (an explicit Deny; the statement is not edited)" and that everything
// else the statement grants stays. The patch must do exactly that: for
// every narrowed side of a fix on every fixture, the change adds a Deny
// statement covering the side's actions and edits none of the statements
// that grant it (a change the input cannot patch is a by-hand step).
func TestNarrowPatchIsTheDenyItsLabelSays(t *testing.T) {
	t.Parallel()
	variants, err := filepath.Glob(filepath.Join(repoRoot(t), "tests", "fixtures", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, v := range variants {
		name := filepath.Base(filepath.Dir(v)) + "/" + filepath.Base(v)
		in := scansFor(t, copyTree(t, v))["normalized.golden.json"]
		l, lerr := Load(context.Background(), in)
		if lerr != nil {
			t.Fatal(lerr)
		}
		a, aerr := Analyze(l, in.Config, DefaultFailOn)
		if aerr != nil {
			t.Fatal(aerr)
		}
		for i := range a.Findings {
			checked += checkNarrows(t, name, l, a, &a.Findings[i])
		}
	}
	t.Logf("%d narrowed sides checked against their patch", checked)
	if checked == 0 {
		t.Fatal("no narrow patch checked")
	}
}

// checkNarrows checks the narrowed sides of one finding's fix against their
// patches (checkDenyOnly); on the identity side, also that the principal
// cannot take the Deny away (review of item 45): every rewrite of its own
// policies (PutRolePolicy, AttachRolePolicy, CreatePolicyVersion on itself:
// CAN_ESCALATE[iam:modify-policy]; SetDefaultPolicyVersion back to a
// version without the Deny: iam:set-default-version) is cut in the same fix, and every policy that grants the side holds its own copy
// of the Deny (deleting or detaching one takes its grant with it). It
// returns how many sides it checked.
func checkNarrows(t *testing.T, name string, l *Loaded, a *Analysis, f *rules.Finding) int {
	t.Helper()
	g := a.AccessGraph
	if !slices.ContainsFunc(f.Fix, func(s rules.FixStep) bool {
		return strings.Contains(s.Policy, "(an explicit Deny") || strings.Contains(s.Policy, "(RestrictPublicBuckets on")
	}) {
		return 0
	}
	checked := 0
	for k, id := range f.ChokepointEdge {
		if f.ChokepointFix[k] < 0 {
			continue
		}
		fx := &g.Edge(id).Fixes[f.ChokepointFix[k]]
		if fx.Kind != graph.FixNarrow || len(fx.Grants) == 0 || len(fx.Actions) == 0 {
			continue
		}
		c := remediate.ForEdge(&remediate.Input{Inventory: l.Inventory, Graph: g, Intended: a.intended}, id, fx)
		if c.TODO != "" {
			continue // patched by hand, as the step says
		}
		checked++
		checkDenyOnly(t, name, g.Describe(id), fx, &c)
		if fx.Side != graph.SideIdentity {
			continue
		}
		for _, esc := range g.Out(g.Edge(id).From) {
			e := g.Edge(esc)
			if e.Kind == graph.CanEscalate && (e.Sub == "iam:modify-policy" || e.Sub == "iam:set-default-version") &&
				g.Node(e.To).Identity == g.Node(e.From).Identity && !slices.Contains(f.ChokepointEdge, esc) {
				t.Errorf("%s: %s: the Deny goes in a policy of %s, which may rewrite its policies (%s), and the fix leaves that",
					name, g.Describe(id), g.Node(e.From).Identity, g.Describe(esc))
			}
		}
		for _, gr := range fx.Grants {
			if !slices.ContainsFunc(c.Edits, func(e remediate.Edit) bool {
				return e.Op == remediate.OpAddStatement && e.Policy == gr.Policy && e.Statement != nil && e.Statement.Effect == model.EffectDeny
			}) {
				t.Errorf("%s: %s: %s grants it and holds no copy of the Deny: deleting another policy would leave it granting", name, g.Describe(id), gr.Policy)
			}
		}
	}
	return checked
}

// checkDenyOnly: the change adds a Deny naming every action the side
// narrows (or a wildcard covering it), and removes nothing from the
// statements that grant the side.
func checkDenyOnly(t *testing.T, name, edge string, fx *graph.Fix, c *remediate.Change) {
	t.Helper()
	var denied []string
	for i := range c.Edits {
		e := &c.Edits[i]
		switch {
		case e.Op == remediate.OpRestrictPublic:
			denied = append(denied, fx.Actions...) // a public grant: its label says RestrictPublicBuckets
		case e.Op == remediate.OpAddStatement && e.Statement != nil && e.Statement.Effect == model.EffectDeny:
			denied = append(denied, e.Statement.Action...)
		case e.Op == remediate.OpRemoveValues || e.Op == remediate.OpRemoveStatement || e.Op == remediate.OpSetValues:
			if slices.ContainsFunc(fx.Grants, func(gr graph.Grant) bool { return gr.Policy == e.Policy && gr.Statement == e.Index }) {
				t.Errorf("%s: %s: the narrow edits the granting statement %s #%d (%s); its label says it is not edited", name, edge, e.Policy, e.Index, e.Op)
			}
		}
	}
	for _, act := range fx.Actions {
		if !slices.ContainsFunc(denied, func(d string) bool { return covers(d, act) }) {
			t.Errorf("%s: %s: the narrow says it stops granting %s by a Deny; the patch denies %v", name, edge, act, denied)
		}
	}
}

// covers: an action pattern matches the action (a wildcard of its own).
func covers(pattern, action string) bool {
	p, a := strings.ToLower(pattern), strings.ToLower(action)
	if p == a || p == "*" {
		return true
	}
	if pre, ok := strings.CutSuffix(p, "*"); ok {
		return strings.HasPrefix(a, pre)
	}
	return false
}

// Review of item 45: the Deny of an identity-side narrow goes in the
// principal's own policies, so the principal must not be able to take it
// away. Scenario 1, whose cut narrows payments-api's kms:Decrypt on "*" by
// a Deny in its inline policy:
//   - the role may PutRolePolicy on itself: it could rewrite that policy;
//     the escalation is an edge, and the same fix cuts it;
//   - a second inline policy grants kms:Decrypt too: each gets its own
//     Deny, so deleting either takes its grant with its copy;
//   - both, with DeleteRolePolicy on itself.
func TestNarrowDenyHoldsAgainstSelfModification(t *testing.T) {
	t.Parallel()
	selfEdit := `{ Sid = "SelfEdit", Effect = "Allow", Action = ["iam:PutRolePolicy", "iam:DeleteRolePolicy"], Resource = aws_iam_role.payments_api.arn }`
	second := func(dir string) {
		f := filepath.Join(dir, "terraform", "role.tf")
		data, err := os.ReadFile(f) //nolint:gosec // G304: the test's own temporary copy
		if err != nil {
			t.Fatal(err)
		}
		extra := "\nresource \"aws_iam_role_policy\" \"payments_api_extra\" {\n  name = \"extra\"\n  role = aws_iam_role.payments_api.id\n" +
			"  policy = jsonencode({\n    Version   = \"2012-10-17\"\n    Statement = [{ Sid = \"DecryptToo\", Effect = \"Allow\", Action = [\"kms:Decrypt\"], Resource = \"*\" }]\n  })\n}\n"
		if err := os.WriteFile(f, append(data, extra...), 0o600); err != nil { //nolint:gosec // G703: the test's own temporary copy
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name               string
		edit               func(dir string)
		escalates, copies2 bool
	}{
		{"PutRolePolicy on itself", func(dir string) { addStatement(t, dir, selfEdit) }, true, false},
		{"two granting policies", second, false, true},
		{"both", func(dir string) { addStatement(t, dir, selfEdit); second(dir) }, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", "01_classic", "vulnerable"))
			tc.edit(dir)
			in := scansFor(t, dir)["normalized.golden.json"]
			l, err := Load(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			a, err := Analyze(l, in.Config, DefaultFailOn)
			if err != nil {
				t.Fatal(err)
			}
			f := findingFor(a, "DARB-PATH-001", piiBucket)
			if f == nil {
				t.Fatal("no finding for the PII bucket")
			}
			if checkNarrows(t, tc.name, l, a, f) == 0 {
				t.Fatalf("the fix narrows nothing: %v", f.Chokepoints)
			}
			g := a.AccessGraph
			esc := slices.ContainsFunc(f.ChokepointEdge, func(id graph.EdgeID) bool {
				e := g.Edge(id)
				return e.Kind == graph.CanEscalate && e.Sub == "iam:modify-policy" && g.Node(e.From).Identity == apiRole
			})
			if esc != tc.escalates {
				t.Errorf("the fix cuts payments-api's rewrite of its own policies: %t, want %t (%v)", esc, tc.escalates, f.Chokepoints)
			}
			if tc.copies2 && !slices.ContainsFunc(f.Fix, func(s rules.FixStep) bool { return strings.Contains(s.Policy, "DecryptToo") }) {
				t.Errorf("the narrow does not name the second granting statement: %v", f.Fix)
			}
		})
	}
}
