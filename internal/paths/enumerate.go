package paths

import (
	"slices"

	"github.com/r3oof-900/darb/internal/graph"
)

// enumerate lists simple paths from the entry to each jewel, shortest first
// (item 32): iterative deepening by edge count, each walk pruned by the
// least number of edges from a state to a wanted jewel, so the paths of
// length d are all found before any of length d+1, in edge order within a
// length. At MaxPaths per jewel the longer paths are the ones dropped (the
// old depth-first walk in edge order could fill the cap with escalations
// and never find a direct read). A jewel is marked truncated when a further
// path exists past its cap (or the walk stopped once every cap was full, so
// more may exist), or when the depth cap stops a walk from which the jewel
// is still reachable.
//
// One depth-first walk lists every path when no cap is reached, which is
// the common case: its paths, stably sorted by length, are exactly those of
// the shortest-first walk (within a length both follow edge order). Only
// the jewels whose cap it reached are listed again, shortest first: the
// iterative deepening is a constant factor dearer (the CI benchmark of
// paths.Analyze rose 143% with it alone).
func enumerate(g *graph.Graph, entry graph.NodeID, jewels []graph.NodeID, opts *Options) (paths map[graph.NodeID][]Path, truncated map[graph.NodeID]bool) {
	d := &dfs{
		g: g, opts: opts, out: map[graph.NodeID][]Path{}, truncated: map[graph.NodeID]bool{},
		want: map[graph.NodeID]bool{}, onPath: map[graph.NodeID]bool{entry: true}, deep: map[state]map[graph.NodeID]bool{},
	}
	for _, j := range jewels {
		d.want[j] = true
	}
	d.walk(state{entry, full})
	var capped []graph.NodeID
	for _, j := range jewels {
		if len(d.out[j]) >= opts.MaxPaths || d.stopped {
			capped = append(capped, j)
			continue
		}
		slices.SortStableFunc(d.out[j], func(a, b Path) int { return len(a) - len(b) })
	}
	if len(capped) > 0 {
		p, t := shortestFirst(g, entry, capped, opts)
		for _, j := range capped {
			d.out[j], d.truncated[j] = p[j], t[j] || d.truncated[j]
		}
	}
	return d.out, d.truncated
}

// shortestFirst lists the paths to jewels by iterative deepening (above).
func shortestFirst(g *graph.Graph, entry graph.NodeID, jewels []graph.NodeID, opts *Options) (paths map[graph.NodeID][]Path, truncated map[graph.NodeID]bool) {
	w := &walker{
		g: g, opts: opts, out: map[graph.NodeID][]Path{}, truncated: map[graph.NodeID]bool{},
		want: map[graph.NodeID]bool{}, onPath: map[graph.NodeID]bool{entry: true}, deep: map[state]map[graph.NodeID]bool{},
	}
	for _, j := range jewels {
		w.want[j] = true
	}
	start := state{entry, full}
	w.dist = distances(g, start, w.want)
	for w.limit = 1; w.limit <= opts.MaxDepth && !w.stopped; w.limit++ {
		w.walk(start)
	}
	if w.stopped {
		for _, j := range jewels {
			if len(w.out[j]) == opts.MaxPaths {
				w.truncated[j] = true
			}
		}
	}
	return w.out, w.truncated
}

// distances: for every state reachable from start, the least number of
// edges to a wanted jewel (a lower bound for a simple path); a state that
// reaches none is absent.
func distances(g *graph.Graph, start state, want map[graph.NodeID]bool) map[state]int {
	preds := map[state][]state{}
	seen := map[state]bool{start: true}
	queue := []state{start}
	var states []state
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		states = append(states, s)
		for _, id := range g.Out(s.node) {
			e := g.Edge(id)
			if !traversed(e) || !allowed(s.mode, e) {
				continue
			}
			next := state{e.To, target(e)}
			preds[next] = append(preds[next], s)
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	dist := map[state]int{}
	var back []state
	for _, s := range states {
		if want[s.node] {
			dist[s] = 0
			back = append(back, s)
		}
	}
	for len(back) > 0 {
		s := back[0]
		back = back[1:]
		for _, p := range preds[s] {
			if _, ok := dist[p]; !ok {
				dist[p] = dist[s] + 1
				back = append(back, p)
			}
		}
	}
	return dist
}

type walker struct {
	g         *graph.Graph
	opts      *Options
	out       map[graph.NodeID][]Path
	truncated map[graph.NodeID]bool
	want      map[graph.NodeID]bool
	onPath    map[graph.NodeID]bool
	deep      map[state]map[graph.NodeID]bool // reach from a state, for the depth cap
	dist      map[state]int                   // least edges from a state to a wanted jewel
	limit     int                             // the length of the paths this walk records
	stack     Path
	filled    int
	stopped   bool
}

// walk extends the stack towards paths of exactly limit edges, recording
// each wanted jewel it reaches at that length.
func (w *walker) walk(s state) {
	for _, id := range w.g.Out(s.node) {
		e := w.g.Edge(id)
		if !traversed(e) || !allowed(s.mode, e) || w.onPath[e.To] {
			continue
		}
		if w.filled == len(w.want) {
			w.stopped = true
			return
		}
		next := state{e.To, target(e)}
		d, reaches := w.dist[next]
		if !reaches {
			continue // no wanted jewel past this edge
		}
		if len(w.stack)+1+d > w.limit {
			if w.limit == w.opts.MaxDepth {
				w.depthCapped(next) // only longer paths are left: past the depth cap
			}
			continue
		}
		w.stack = append(w.stack, id)
		if len(w.stack) == w.limit {
			w.record(e.To)
		} else {
			w.onPath[e.To] = true
			w.walk(next)
			delete(w.onPath, e.To)
		}
		w.stack = w.stack[:len(w.stack)-1]
	}
}

func (w *walker) record(node graph.NodeID) {
	if !w.want[node] {
		return
	}
	if len(w.out[node]) >= w.opts.MaxPaths {
		w.truncated[node] = true
		return
	}
	w.out[node] = append(w.out[node], slices.Clone(w.stack))
	if len(w.out[node]) == w.opts.MaxPaths {
		w.filled++
	}
}

// depthCapped marks the jewels still reachable from a state the depth cap
// did not let the walk enter.
func (w *walker) depthCapped(s state) {
	reached, ok := w.deep[s]
	if !ok {
		reached = reachFrom(w.g, s)
		w.deep[s] = reached
	}
	for j := range reached {
		if w.want[j] {
			w.truncated[j] = true
		}
	}
}

// dfs is the one depth-first walk of enumerate: every path in edge order,
// up to MaxPaths per jewel and MaxDepth edges.
type dfs struct {
	g         *graph.Graph
	opts      *Options
	out       map[graph.NodeID][]Path
	truncated map[graph.NodeID]bool
	want      map[graph.NodeID]bool
	onPath    map[graph.NodeID]bool
	deep      map[state]map[graph.NodeID]bool
	stack     Path
	filled    int
	stopped   bool
}

func (d *dfs) walk(s state) {
	for _, id := range d.g.Out(s.node) {
		e := d.g.Edge(id)
		if !traversed(e) || !allowed(s.mode, e) || d.onPath[e.To] {
			continue
		}
		if d.filled == len(d.want) {
			d.stopped = true
			return
		}
		next := state{e.To, target(e)}
		if len(d.stack) >= d.opts.MaxDepth {
			markDeep(d.g, d.deep, d.want, d.truncated, next)
			continue
		}
		d.stack = append(d.stack, id)
		if d.want[e.To] {
			if len(d.out[e.To]) >= d.opts.MaxPaths {
				d.truncated[e.To] = true
			} else {
				d.out[e.To] = append(d.out[e.To], slices.Clone(d.stack))
				if len(d.out[e.To]) == d.opts.MaxPaths {
					d.filled++
				}
			}
		}
		d.onPath[e.To] = true
		d.walk(next)
		delete(d.onPath, e.To)
		d.stack = d.stack[:len(d.stack)-1]
	}
}

// markDeep marks the wanted jewels still reachable from a state the depth
// cap did not let a walk enter.
func markDeep(g *graph.Graph, deep map[state]map[graph.NodeID]bool, want, truncated map[graph.NodeID]bool, s state) {
	reached, ok := deep[s]
	if !ok {
		reached = reachFrom(g, s)
		deep[s] = reached
	}
	for j := range reached {
		if want[j] {
			truncated[j] = true
		}
	}
}
