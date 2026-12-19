package paths

import (
	"fmt"
	"slices"

	"github.com/r3oof-900/darb/internal/graph"
)

// How a node was reached decides which edges may follow (DESIGN.md §7.2):
// after RUNS_AS a pod holds its cloud identity, not its Kubernetes token;
// after RUNS_AS[k8s-token] it holds only the token (RBAC); after
// creating a pod (RBAC) it holds both.
type mode uint8

const (
	full mode = iota
	identity
	k8s
	modes
)

func target(e *graph.Edge) mode {
	switch {
	case e.Kind == graph.RunsAs && e.Sub == "k8s-token", e.Kind == graph.MapsTo, e.Kind == graph.CanEscalate && e.Sub == "sa-token":
		return k8s // Kubernetes API access as that subject (a legacy token: RBAC only)
	case e.Kind == graph.RunsAs:
		return identity
	}
	return full
}

// allowed: with the cloud identity only (identity), neither RBAC nor
// minting a token is possible; with the account's own Kubernetes token
// (k8s), RBAC is, and minting when the account itself holds that right
// ("minted-self"); after an RBAC escalation (full), everything is.
func allowed(m mode, e *graph.Edge) bool {
	// A Kubernetes Secret read (CAN_READ_PLAINTEXT[k8s]) is RBAC too, and so
	// is one through creating a pod that names it ([pod-create]).
	rbac := e.Kind == graph.CanEscalate && (e.Sub == "rbac" || e.Sub == graph.SubRBACBind || e.Sub == graph.SubRBACEscalate) ||
		e.Kind == graph.CanReadPlaintext && (e.Sub == "k8s" || e.Sub == graph.SubPodCreate)
	mint := e.Kind == graph.Assumes && (e.Sub == "minted" || e.Sub == "minted-self")
	switch m {
	case identity:
		return !rbac && !mint
	case k8s:
		return rbac || e.Kind == graph.Assumes && e.Sub == "minted-self"
	case full, modes:
	}
	return true
}

// traversed: the read and decrypt edges are reached only through the
// derived CAN_READ_PLAINTEXT, which needs both; a destroy is an end, not a
// way on (DARB-POST-014 reads it).
func traversed(e *graph.Edge) bool {
	return e.Kind != graph.CanRead && e.Kind != graph.CanDecrypt && e.Kind != graph.CanDestroy
}

type state struct {
	node graph.NodeID
	mode mode
}

// Options bound the search.
type Options struct {
	MaxDepth int // default 10
	MaxPaths int // per (entry, jewel); default 100
	// Cost is an edge's cut cost (>= 0), Uncuttable, or Default: priced
	// from its fixes (graph.Edge.Fixes).
	Cost func(graph.EdgeID) int64
	// Surcharge, when set, is added to every known side of an edge (a
	// likely-intended read, item 9); its sides resting only on a resolve
	// step do not count.
	Surcharge func(graph.EdgeID) int64
}

// Path is a sequence of edges from an entry to a jewel.
type Path []graph.EdgeID

// Pair is what the search found between one entry and one jewel.
type Pair struct {
	Entry, Jewel graph.NodeID
	Paths        []Path // deterministic order; at most MaxPaths
	Truncated    bool   // more paths exist than MaxPaths, or deeper than MaxDepth
	// Protected: the declared route of the pair (Select.Protected), not
	// among Paths; nil when the pair has none.
	Protected Path
}

// Analyze finds, for every entry, the jewels it reaches and the paths
// (bounded); the cut of each finding is CutFor's.
func Analyze(g *graph.Graph, entries, jewels []graph.NodeID, opts Options) []Pair {
	if opts.MaxDepth == 0 {
		opts.MaxDepth = 10
	}
	if opts.MaxPaths == 0 {
		opts.MaxPaths = 100
	}
	isJewel := map[graph.NodeID]bool{}
	for _, j := range jewels {
		isJewel[j] = true
	}
	var out []Pair
	for _, entry := range entries {
		reached := reach(g, entry)
		var found []graph.NodeID
		for j := range isJewel {
			if reached[j] && j != entry {
				found = append(found, j)
			}
		}
		if len(found) == 0 {
			continue
		}
		slices.Sort(found)
		// One walk per entry, shared by its jewels.
		paths, truncated := enumerate(g, entry, found, &opts)
		for _, j := range found {
			out = append(out, Pair{Entry: entry, Jewel: j, Paths: paths[j], Truncated: truncated[j]})
		}
	}
	return out
}

// Reachable returns the nodes reachable from entry (multi-mode BFS); exact
// and linear in the graph size.
func Reachable(g *graph.Graph, entry graph.NodeID) map[graph.NodeID]bool { return reach(g, entry) }

func reach(g *graph.Graph, entry graph.NodeID) map[graph.NodeID]bool {
	return reachFrom(g, state{entry, full})
}

func reachFrom(g *graph.Graph, start state) map[graph.NodeID]bool {
	seen := map[state]bool{start: true}
	nodes := map[graph.NodeID]bool{start.node: true}
	queue := []state{start}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for _, id := range g.Out(s.node) {
			e := g.Edge(id)
			if !traversed(e) || !allowed(s.mode, e) {
				continue
			}
			next := state{e.To, target(e)}
			if !seen[next] {
				seen[next] = true
				nodes[e.To] = true
				queue = append(queue, next)
			}
		}
	}
	return nodes
}

// TruncationDetail says what a truncated path listing means and how to
// raise the caps (item 18; the caps are per entry and jewel pair).
func TruncationDetail(maxPaths, maxDepth int) string {
	return fmt.Sprintf("the path search for this pair stopped at %d paths or %d edges (paths.max_per_pair, paths.max_depth in darb.yaml raise them); "+
		"no finding is hidden: the cut covers every path, and the paths listed, the worst case and the score are from the shortest ones found", maxPaths, maxDepth)
}

// Tree is the multi-mode BFS of Reachable from one entry, kept as parent
// links: WalkTo gives the fewest-edge walk to a node.
type Tree struct {
	start  state
	parent map[state]link
	first  map[graph.NodeID]state
}

type link struct {
	from state
	edge graph.EdgeID
}

// Shortest walks every node reachable from entry once (the multi-mode BFS
// of Reachable); ties keep the edge order of the graph, so a walk is
// deterministic.
func Shortest(g *graph.Graph, entry graph.NodeID) *Tree {
	t := &Tree{start: state{entry, full}, parent: map[state]link{}, first: map[graph.NodeID]state{}}
	t.first[entry] = t.start
	seen := map[state]bool{t.start: true}
	queue := []state{t.start}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for _, id := range g.Out(s.node) {
			e := g.Edge(id)
			if !traversed(e) || !allowed(s.mode, e) {
				continue
			}
			next := state{e.To, target(e)}
			if seen[next] {
				continue
			}
			seen[next], t.parent[next] = true, link{s, id}
			if _, ok := t.first[e.To]; !ok {
				t.first[e.To] = next
			}
			queue = append(queue, next)
		}
	}
	return t
}

// WalkTo returns the edges of the fewest-edge walk to n (empty for the
// entry itself); ok is false when n is not reached.
func (t *Tree) WalkTo(n graph.NodeID) (walk []graph.EdgeID, ok bool) {
	s, ok := t.first[n]
	if !ok {
		return nil, false
	}
	for s != t.start {
		l := t.parent[s]
		walk = append(walk, l.edge)
		s = l.from
	}
	slices.Reverse(walk)
	return walk, true
}
