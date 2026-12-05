package app

import (
	"slices"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

// checkCuts (items 42, 43, 45) checks one fixture's findings: a fix and an
// alternative cost what they state (each change once, in every list), a fix
// holds no change it does not need,
// cuts only edges between the entry and this jewel, and every side it makes
// that holds only with a rewrite removed has that rewrite's edge cut in the
// same fix. It runs in TestConditionalSidesSayRequires's pass over every
// fixture (one analysis each: the race build is slow). It returns how many
// cuts and conditional sides it checked.
func checkCuts(t *testing.T, name string, a *Analysis) (cuts, conditional int) {
	t.Helper()
	g := a.AccessGraph
	for i := range a.Findings {
		f := &a.Findings[i]
		if f.Kind != "path" || f.NoFix || len(f.Fix) == 0 {
			continue
		}
		cuts++
		checkList(t, name, f, "fix", f.Fix, f.CutCost, true)
		checkList(t, name, f, "alternative_fix_detail", f.AlternativeDetail, f.AlternativeCost, true)
		checkList(t, name, f, "other_side_fix", f.OtherSideFix, -1, false)
		conditional += metInCut(t, name, f, g, f.AlternativeEdge, f.AlternativeFix, "alternative")
		if len(f.CutRedundant) > 0 {
			t.Errorf("%s: %s -> %s: the cut holds without %v", name, f.Entry, f.Jewel, f.CutRedundant)
		}
		for _, id := range f.ChokepointEdge {
			if !between(g, f.EntryID, f.JewelID, id) {
				t.Errorf("%s: %s -> %s: the fix cuts %s, on no way to this jewel (item 43)", name, f.Entry, f.Jewel, g.Describe(id))
			}
		}
		conditional += metInCut(t, name, f, g, f.ChokepointEdge, f.ChokepointFix, "fix")
	}
	return cuts, conditional
}

// checkList (item 45): one step per change in a list, its costs summing to
// the cost it states (want < 0: none), and, in a cut's list, no requirement
// shown (another of its steps meets it: metInCut).
func checkList(t *testing.T, name string, f *rules.Finding, list string, steps []rules.FixStep, want int64, cut bool) {
	t.Helper()
	var sum int64
	seen := map[[4]string]bool{}
	for i := range steps {
		s := &steps[i]
		sum += s.Cost
		k := [4]string{s.Side, s.Kind, s.Policy, s.Resolve}
		if seen[k] {
			t.Errorf("%s: %s -> %s: %s lists the change %v twice", name, f.Entry, f.Jewel, list, k)
		}
		seen[k] = true
		if cut && len(s.Requires) > 0 {
			t.Errorf("%s: %s -> %s: %s shows %v, which another of its steps meets", name, f.Entry, f.Jewel, list, s.Requires)
		}
	}
	if want >= 0 && sum != want {
		t.Errorf("%s: %s -> %s: %s's steps cost %d, it states %d", name, f.Entry, f.Jewel, list, sum, want)
	}
}

// metInCut: every side of a cut (its ways) that holds only with a rewrite
// removed has that rewrite's edge in the same cut; how many there are.
func metInCut(t *testing.T, name string, f *rules.Finding, g *graph.Graph, edges []graph.EdgeID, fixes []int, list string) int {
	t.Helper()
	n := 0
	for k, id := range edges {
		if fixes[k] < 0 {
			continue
		}
		for _, r := range g.Edge(id).Fixes[fixes[k]].Requires {
			n++
			if !slices.ContainsFunc(edges, func(c graph.EdgeID) bool {
				e := g.Edge(c)
				return g.Node(e.From).Kind == model.KindRewritten && g.Node(e.From).Identity == r.From && g.Node(e.To).Identity == r.On
			}) {
				t.Errorf("%s: %s -> %s: %s holds only with %v removed from %s on %s, and the %s leaves that rewrite",
					name, f.Entry, f.Jewel, g.Describe(id), r.Remove, r.From, r.On, list)
			}
		}
	}
	return n
}

// between: edge id lies on a walk from the entry's node to the jewel's: its
// source is reached from the entry, and the jewel from its target (or, for
// a decrypt, from the data its key protects).
func between(g *graph.Graph, entry, jewel model.ID, id graph.EdgeID) bool {
	from, ok1 := g.Lookup(entry)
	to, ok2 := g.Lookup(jewel)
	if !ok1 || !ok2 {
		return true // the entry is a workload's principal: checked by the cut itself
	}
	e := g.Edge(id)
	target := e.To
	if e.For != graph.NoNode {
		target = e.For
	}
	// A leaked key's edge (HOLDS_KEY) leads into the entry itself.
	return (e.To == from || reaches(g, from, e.From)) && reaches(g, target, to)
}

func reaches(g *graph.Graph, a, b graph.NodeID) bool {
	seen := map[graph.NodeID]bool{a: true}
	queue := []graph.NodeID{a}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if n == b {
			return true
		}
		for _, id := range g.Out(n) {
			if to := g.Edge(id).To; !seen[to] {
				seen[to] = true
				queue = append(queue, to)
			}
		}
	}
	return false
}
