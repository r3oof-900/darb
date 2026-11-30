package paths

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// Item 42: the cut the network finds is complete but may not be the
// cheapest, and may hold a change it does not need.
//
//   - The network pays a change once per phase of the search (before and
//     after a CAN_ESCALATE): one arc for both would let a flow cross from
//     one phase to the other through it. A change that breaks edges in both
//     phases (a statement granting both the read and the Put* of its
//     rewrite) is then priced twice. improve tries each such change as
//     paid (its arcs free in both phases) and keeps the cheapest cut at its
//     true price, greedily.
//   - prune drops every change the cut is complete without (a breadth-first
//     search over the finding's moves): no change of the result can go.
//   - A side that holds only together with removing the principal's rewrite
//     of the same resource (graph.Fix.Requires) keeps that rewrite's edge
//     broken in the same cut: the graph's rewritten node may be cut
//     elsewhere while the principal still reads directly.

// cutter finds and checks the cuts of one finding.
type cutter struct {
	g         *graph.Graph
	entry     graph.NodeID
	jewel     graph.NodeID
	sel       *Select
	opts      *Options
	ex        *exclude
	rewritten map[[2]string][]graph.EdgeID // (principal, resource) -> the rewritten node's edges to it
	moves     []step                       // the finding's moves (relevant)
	dear      map[string]int64             // each change's price (dearest)
	// edgeParts: the changes of each way of an edge, found once (broken is
	// asked for every edge of every search).
	edgeParts map[graph.EdgeID][][]string
}

// newCutter: the cutter of the finding whose network is w (its moves and
// prices, computed once).
func newCutter(w *network, entry graph.NodeID) *cutter {
	return &cutter{g: w.g, entry: entry, jewel: w.jewel, sel: w.sel, opts: w.opts, ex: w.ex, moves: w.moves, dear: w.dearest}
}

// rewrites: the edges of from's rewritten node to on (found once per
// cutter, when a side first needs them).
func (c *cutter) rewrites(from, on string) []graph.EdgeID {
	if c.rewritten == nil {
		c.rewritten = map[[2]string][]graph.EdgeID{}
		for i := range c.g.NumEdges() {
			id := graph.EdgeID(i)
			e := c.g.Edge(id)
			if c.g.Node(e.From).Kind == model.KindRewritten {
				k := [2]string{c.g.Node(e.From).Identity, c.g.Node(e.To).Identity}
				c.rewritten[k] = append(c.rewritten[k], id)
			}
		}
	}
	return c.rewritten[[2]string{from, on}]
}

// parts: the changes a way needs, by name: its own statements' change (the
// way itself when it names no statement), each detach group, each resolve.
func parts(g *graph.Graph, w *Way) []string {
	var out []string
	if w.HasKnown {
		if k := knownChange(g, w); k != "" {
			out = append(out, "change "+k)
		} else {
			out = append(out, "way "+strconv.Itoa(int(w.Edge))+"/"+strconv.Itoa(w.Fix))
		}
	}
	for _, d := range w.Detach {
		out = append(out, d.Group)
	}
	for _, r := range w.Resolve {
		out = append(out, "resolve "+r.Policy+"|"+r.Command)
	}
	return out
}

func within(ps []string, set map[string]bool) bool {
	if len(ps) == 0 {
		return false
	}
	for _, p := range ps {
		if !set[p] {
			return false
		}
	}
	return true
}

// broken: whether the changes in set break edge id (every part of one of
// its ways).
func (c *cutter) broken(id graph.EdgeID, set map[string]bool) bool {
	ps, ok := c.edgeParts[id]
	if !ok {
		for _, w := range ways(c.g, id, c.opts) {
			ps = append(ps, parts(c.g, &w))
		}
		if c.edgeParts == nil {
			c.edgeParts = map[graph.EdgeID][][]string{}
		}
		c.edgeParts[id] = ps
	}
	for _, p := range ps {
		if within(p, set) {
			return true
		}
	}
	return false
}

// holds: the changes in set leave no move of the finding from the entry to
// the jewel, and every side they make that holds only with a rewrite
// removed has that rewrite's edges broken too.
func (c *cutter) holds(ws []Way, set map[string]bool) bool {
	memo := map[graph.EdgeID]bool{}
	gone := func(id graph.EdgeID) bool {
		v, ok := memo[id]
		if !ok {
			v = c.broken(id, set)
			memo[id] = v
		}
		return v
	}
	if !breaksIf(c.g, c.entry, c.jewel, c.sel, gone) {
		return false
	}
	for i := range ws {
		if !within(parts(c.g, &ws[i]), set) || ws[i].Fix < 0 {
			continue
		}
		for _, r := range c.g.Edge(ws[i].Edge).Fixes[ws[i].Fix].Requires {
			for _, id := range c.rewrites(r.From, r.On) {
				if !gone(id) {
					return false
				}
			}
		}
	}
	return true
}

// partCost: what one change costs in a cut (a statement change at its
// dearest way, as price counts it).
func partCost(g *graph.Graph, ws []Way) map[string]int64 {
	out := map[string]int64{}
	for i := range ws {
		w := &ws[i]
		if w.HasKnown {
			p := parts(g, w)[0]
			out[p] = max(out[p], w.Known)
		}
		for _, d := range w.Detach {
			out[d.Group] = max(out[d.Group], d.Cost)
		}
	}
	return out
}

// satisfy adds, for each side of the cut that holds only with a rewrite
// removed, the cheapest way of each rewritten edge it leaves (item 42).
func (c *cutter) satisfy(ws []Way) []Way {
	set := setOf(c.g, ws)
	out := slices.Clone(ws)
	for i := range ws {
		if ws[i].Fix < 0 {
			continue
		}
		for _, r := range c.g.Edge(ws[i].Edge).Fixes[ws[i].Fix].Requires {
			out = c.cutRewrite(out, set, r.From, r.On)
		}
	}
	return out
}

// cutRewrite adds the cheapest way of each edge of from's rewritten node to
// on that the changes in set leave, and its changes to set.
func (c *cutter) cutRewrite(out []Way, set map[string]bool, from, on string) []Way {
	for _, id := range c.rewrites(from, on) {
		if c.broken(id, set) {
			continue
		}
		if add, ok := c.cheapest(id); ok {
			out = append(out, add)
			for _, p := range parts(c.g, &add) {
				set[p] = true
			}
		}
	}
	return out
}

// cheapest: the way of an edge with the lowest known cost, then the fewest
// resolve steps.
func (c *cutter) cheapest(id graph.EdgeID) (Way, bool) {
	ws := ways(c.g, id, c.opts)
	ws = slices.DeleteFunc(ws, func(w Way) bool { return c.ex.skips(c.g, &w) || len(parts(c.g, &w)) == 0 })
	if len(ws) == 0 {
		return Way{}, false
	}
	return slices.MinFunc(ws, func(a, b Way) int { return cmp.Or(cmp.Compare(a.Known, b.Known), len(a.Resolve)-len(b.Resolve)) }), true
}

func setOf(g *graph.Graph, ws []Way) map[string]bool {
	set := map[string]bool{}
	for i := range ws {
		for _, p := range parts(g, &ws[i]) {
			set[p] = true
		}
	}
	return set
}

// prune drops the changes the cut holds without, dearest first (then by
// name), and the ways that needed them.
func (c *cutter) prune(ws []Way) []Way {
	ws = c.satisfy(ws)
	set := setOf(c.g, ws)
	if !c.holds(ws, set) {
		return ws // never expected: the network's cut is complete
	}
	cost := partCost(c.g, ws)
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(cmp.Compare(cost[b], cost[a]), cmp.Compare(a, b)) })
	for _, n := range names {
		delete(set, n)
		if !c.holds(ws, set) {
			set[n] = true
		}
	}
	return slices.DeleteFunc(ws, func(w Way) bool { return !within(parts(c.g, &w), set) })
}

// improve: the network's cut, pruned, then the cheapest found by paying
// for one more change made in both phases at a time (item 42).
func (c *cutter) improve(w *network, ws []Way) []Way {
	best := c.prune(ws)
	bestCost, _, _ := price(c.g, best, c.dear)
	free := map[string]bool{}
	for {
		var pick string
		var pickWays []Way
		pickCost := bestCost
		for _, name := range w.multiUse() {
			if free[name] {
				continue
			}
			f := map[string]bool{name: true}
			for k := range free {
				f[k] = true
			}
			cut, ok := w.solveFree(f)
			if !ok {
				continue
			}
			cand := c.prune(reuse(c.g, w.chosen(cut), c.opts, c.ex))
			if cost, _, _ := price(c.g, cand, c.dear); cost < pickCost {
				pick, pickWays, pickCost = name, cand, cost
			}
		}
		if pick == "" {
			return expand(c.g, c.moves, c.opts, c.ex, best)
		}
		free[pick] = true
		best, bestCost = pickWays, pickCost
	}
}

// Redundant returns the changes of a cut that it holds without (item 42):
// none once pruned. A check after the cut, as Breaks is (item 32).
func Redundant(g *graph.Graph, entry, jewel graph.NodeID, sel *Select, opts *Options, ws []Way) []string {
	c := &cutter{g: g, entry: entry, jewel: jewel, sel: sel, opts: opts} // holds needs no network
	set := setOf(g, ws)
	var out []string
	for name := range set {
		without := map[string]bool{}
		for k := range set {
			without[k] = k != name
		}
		if c.holds(ws, without) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
