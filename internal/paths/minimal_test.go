package paths

import (
	"fmt"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
)

// Items 42 and 43 on random graphs whose edges share changes, before and
// after an escalation (both phases of the search), with edges towards
// another jewel:
//
//	(a) the steps' costs sum to the cut's cost, each change listed once;
//	(b) the chosen changes break every path;
//	(c) the cut is minimal: without any one of its changes a path is left;
//	(d) every edge a step names lies on a way from the entry to the jewel;
//	(e) no cheaper set of changes breaks every path (brute force).
func TestCutIsMinimalAndPricedOnce(t *testing.T) {
	checked, multi := 0, 0
	defer func() { t.Logf("%d cuts checked, %d with two changes or more", checked, multi) }()
	rapid.Check(t, func(rt *rapid.T) {
		x := newTG()
		n := rapid.IntRange(2, 6).Draw(rt, "nodes")
		name := func(i int) string { return fmt.Sprintf("n%d", i) }
		for i := range n {
			x.n(name(i))
		}
		x.n("jewel")
		x.n("other")
		policies := rapid.IntRange(1, 4).Draw(rt, "policies")
		cost := map[string]int64{}
		for p := range policies {
			cost[fmt.Sprintf("p%d", p)] = int64(rapid.IntRange(1, 5).Draw(rt, fmt.Sprintf("cost%d", p)))
		}
		edges := rapid.IntRange(1, 12).Draw(rt, "edges")
		for i := range edges {
			from := rapid.IntRange(0, n-1).Draw(rt, fmt.Sprintf("from%d", i))
			to := rapid.IntRange(0, n+1).Draw(rt, fmt.Sprintf("to%d", i)) // n: the jewel, n+1: another jewel
			if from == to {
				continue
			}
			p := fmt.Sprintf("p%d", rapid.IntRange(0, policies-1).Draw(rt, fmt.Sprintf("policy%d", i)))
			kind, sub, target := graph.Assumes, "sts", ""
			switch {
			case to == n:
				kind, sub, target = graph.CanReadPlaintext, "", "jewel"
			case to == n+1:
				kind, sub, target = graph.CanReadPlaintext, "", "other"
			case rapid.Bool().Draw(rt, fmt.Sprintf("escalate%d", i)):
				kind, sub, target = graph.CanEscalate, "x", name(to)
			default:
				target = name(to)
			}
			fx := graph.Fix{
				Side: graph.SideIdentity, Kind: graph.FixNarrow, Policy: p, Cost: cost[p],
				Grants: []graph.Grant{{Policy: p}},
			}
			x.b.Edge(&graph.Edge{
				From: x.n(name(from)), To: x.n(target), Kind: kind, Sub: sub, For: graph.NoNode,
				Verdict: eval.Allow, Confidence: graph.High, Fixes: []graph.Fix{fx},
			})
		}
		g := x.b.Build()
		entry, jewel := lookup(g, name(0)), lookup(g, "jewel")
		sel := &Select{Dominated: func(graph.NodeID) bool { return true }}
		if !Selected(g, entry, jewel, sel) {
			return
		}
		r := CutFor(g, entry, jewel, sel, &Options{Cost: func(graph.EdgeID) int64 { return Default }})
		if !r.Finite {
			rt.Fatalf("every edge has a fix: the cut is finite")
		}
		var sum int64
		chosen := map[string]bool{}
		for _, s := range r.Steps {
			sum += s.Cost
			p := g.Edge(s.Edge).Fixes[s.Fix].Policy
			if chosen[p] {
				rt.Fatalf("(a) the change %s is listed twice: %+v", p, r.Steps)
			}
			chosen[p] = true
		}
		checked++
		if len(chosen) > 1 {
			multi++
		}
		if sum != r.Cost {
			rt.Fatalf("(a) the steps cost %d, the cut %d", sum, r.Cost)
		}
		breaks := func(set map[string]bool) bool {
			broken := map[graph.EdgeID]bool{}
			for id := range g.NumEdges() {
				if set[g.Edge(graph.EdgeID(id)).Fixes[0].Policy] {
					broken[graph.EdgeID(id)] = true
				}
			}
			return Breaks(g, entry, jewel, sel, broken)
		}
		if !breaks(chosen) {
			rt.Fatalf("(b) a path survives the chosen changes %v", chosen)
		}
		for p := range chosen {
			without := map[string]bool{}
			for q := range chosen {
				without[q] = q != p
			}
			if breaks(without) {
				rt.Fatalf("(c) the change %s is not needed: %v", p, chosen)
			}
		}
		_, moves, _ := relevant(g, entry, jewel, sel)
		for _, s := range r.Steps {
			for _, e := range s.Edges {
				if !slices.ContainsFunc(moves, func(m step) bool { return m.id == e }) {
					rt.Fatalf("(d) the step names %s, on no way to the jewel", g.Describe(e))
				}
			}
		}
		names := make([]string, 0, len(cost))
		for p := range cost {
			names = append(names, p)
		}
		slices.Sort(names)
		for mask := range 1 << len(names) {
			set, c := map[string]bool{}, int64(0)
			for i, p := range names {
				if mask&(1<<i) != 0 {
					set[p], c = true, c+cost[p]
				}
			}
			if c < r.Cost && breaks(set) {
				rt.Fatalf("(e) %v breaks every path at %d, the cut costs %d (%v)", set, c, r.Cost, chosen)
			}
		}
	})
}
