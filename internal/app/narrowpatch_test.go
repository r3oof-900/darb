package app

import (
	"context"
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
		g := a.AccessGraph
		for i := range a.Findings {
			f := &a.Findings[i]
			if !slices.ContainsFunc(f.Fix, func(s rules.FixStep) bool {
				return strings.Contains(s.Policy, "(an explicit Deny") || strings.Contains(s.Policy, "(RestrictPublicBuckets on")
			}) {
				continue
			}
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
			}
		}
	}
	t.Logf("%d narrowed sides checked against their patch", checked)
	if checked == 0 {
		t.Fatal("no narrow patch checked")
	}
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
