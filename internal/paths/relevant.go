package paths

import (
	"slices"

	"github.com/r3oof-900/darb/internal/graph"
)

// step is one move of the search: edge id from state from to state to.
type step struct {
	from, to pstate
	id       graph.EdgeID
}

// relevant: the moves of the search from the entry that lie on a way to
// the jewel (item 43): a state that reaches no sink state takes no part in
// the cut, so an edge towards another jewel is never in it.
func relevant(g *graph.Graph, entry, jewel graph.NodeID, sel *Select) (start pstate, moves []step, sinks []pstate) {
	start = sel.start(entry)
	seen := map[pstate]bool{start: true}
	queue := []pstate{start}
	var all []step
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if sel.sink(s, jewel) {
			sinks = append(sinks, s)
		}
		for _, id := range g.Out(s.node) {
			nx, ok := sel.next(s, id, g.Edge(id))
			if !ok {
				continue
			}
			all = append(all, step{s, nx, id})
			if !seen[nx] {
				seen[nx] = true
				queue = append(queue, nx)
			}
		}
	}
	reaches := coReach(all, sinks)
	for _, m := range all {
		if reaches[m.to] {
			moves = append(moves, m)
		}
	}
	return start, moves, sinks
}

// coReach: the states from which a move leads to a sink state.
func coReach(all []step, sinks []pstate) map[pstate]bool {
	into := map[pstate][]pstate{}
	for _, m := range all {
		into[m.to] = append(into[m.to], m.from)
	}
	reaches := map[pstate]bool{}
	back := slices.Clone(sinks)
	for _, s := range sinks {
		reaches[s] = true
	}
	for len(back) > 0 {
		s := back[len(back)-1]
		back = back[:len(back)-1]
		for _, p := range into[s] {
			if !reaches[p] {
				reaches[p] = true
				back = append(back, p)
			}
		}
	}
	return reaches
}

// dearest: each change of the moves' ways at its dearest way (a statement
// change by the dearest edge kind it breaks, a detach at its group's
// price); a resolve step is free.
func dearest(g *graph.Graph, moves []step, opts *Options, ex *exclude) map[string]int64 {
	out := map[string]int64{}
	seen := map[graph.EdgeID]bool{}
	for _, m := range moves {
		if seen[m.id] || m.to.route != offRoute {
			continue
		}
		seen[m.id] = true
		for _, w := range ways(g, m.id, opts) {
			if ex.skips(g, &w) {
				continue
			}
			ps := parts(g, &w)
			k := 0
			if w.HasKnown {
				out[ps[0]] = max(out[ps[0]], w.Known)
				k = 1
			}
			for i, d := range w.Detach {
				out[ps[k+i]] = max(out[ps[k+i]], d.Cost)
			}
		}
	}
	return out
}

// expand adds to a cut every way of the finding's moves its changes
// already make (item 43): a change lists each edge of the finding it
// breaks, and the chokepoints are all of them (not a way of resolve steps
// only, which changes nothing).
func expand(g *graph.Graph, moves []step, opts *Options, ex *exclude, ws []Way) []Way {
	set := setOf(g, ws)
	out := slices.Clone(ws)
	seen := map[graph.EdgeID]bool{}
	for _, m := range moves {
		if seen[m.id] || m.to.route != offRoute {
			continue
		}
		seen[m.id] = true
		for _, w := range ways(g, m.id, opts) {
			if ex.skips(g, &w) || !within(parts(g, &w), set) || !w.HasKnown && len(w.Detach) == 0 {
				continue // a way of resolve steps only changes nothing
			}
			if !slices.ContainsFunc(out, func(x Way) bool { return x.Edge == w.Edge && x.Fix == w.Fix }) {
				out = append(out, w)
			}
			break // one way per edge: the first the changes make
		}
	}
	return out
}
