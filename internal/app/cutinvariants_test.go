package app

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// Items 42 and 43 on every fixture: a finding's fix costs what its cut
// costs (each change once), holds no change it does not need, and every
// side it makes that holds only with a rewrite removed has that rewrite's
// edge cut in the same fix.
func TestCutInvariantsOnFixtures(t *testing.T) {
	variants, err := filepath.Glob(filepath.Join(repoRoot(t), "tests", "fixtures", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	cuts, conditional := 0, 0
	for _, v := range variants {
		name := filepath.Base(filepath.Dir(v)) + "/" + filepath.Base(v)
		a := analyzeVariant(t, name, nil)
		g := a.AccessGraph
		for i := range a.Findings {
			f := &a.Findings[i]
			if f.Kind != "path" || f.NoFix || len(f.Fix) == 0 {
				continue
			}
			cuts++
			var sum int64
			for _, s := range f.Fix {
				sum += s.Cost
			}
			if sum != f.CutCost {
				t.Errorf("%s: %s -> %s: the fix's steps cost %d, the cut %d", name, f.Entry, f.Jewel, sum, f.CutCost)
			}
			if len(f.CutRedundant) > 0 {
				t.Errorf("%s: %s -> %s: the cut holds without %v", name, f.Entry, f.Jewel, f.CutRedundant)
			}
			for k, id := range f.ChokepointEdge {
				if !between(g, f.EntryID, f.JewelID, id) {
					t.Errorf("%s: %s -> %s: the fix cuts %s, on no way to this jewel (item 43)", name, f.Entry, f.Jewel, g.Describe(id))
				}
				if f.ChokepointFix[k] < 0 {
					continue
				}
				for _, r := range g.Edge(id).Fixes[f.ChokepointFix[k]].Requires {
					conditional++
					if !slices.ContainsFunc(f.ChokepointEdge, func(c graph.EdgeID) bool {
						e := g.Edge(c)
						return g.Node(e.From).Kind == model.KindRewritten && g.Node(e.From).Identity == r.From && g.Node(e.To).Identity == r.On
					}) {
						t.Errorf("%s: %s -> %s: %s holds only with %v removed from %s on %s, and the fix leaves that rewrite",
							name, f.Entry, f.Jewel, g.Describe(id), r.Remove, r.From, r.On)
					}
				}
			}
		}
	}
	t.Logf("%d cuts checked, %d sides conditional on a rewrite", cuts, conditional)
	if cuts == 0 || conditional == 0 {
		t.Fatal("the check checks nothing")
	}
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
