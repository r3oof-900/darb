package posture

import (
	"maps"
	"slices"
	"strconv"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// Impacts of the weighted posture rules (catalog 2.5.0, SCORING.md 2.1):
// an administrator, of AWS or of a cluster, is the whole account or
// cluster; a grant on every resource covers data not yet classified, at
// the weight of confidential data.
const (
	ImpactAdmin = 1000
	ImpactBroad = 700
)

// walks: for each entry point, its BFS tree (paths.Shortest), built on
// the first weighed hit of a rule evaluation and kept for the others.
type walks struct {
	in    *rules.Input
	trees map[graph.NodeID]*paths.Tree
}

func walksOf(in *rules.Input) *walks { return &walks{in: in} }

func (w *walks) all() map[graph.NodeID]*paths.Tree {
	if w.trees == nil {
		w.trees = map[graph.NodeID]*paths.Tree{}
		for e := range w.in.Entries {
			w.trees[e] = paths.Shortest(w.in.Graph, e)
		}
	}
	return w.trees
}

// weigh scores a reached target with the path formula of the path rules
// (SCORING.md 1: exposure ⊗ hops ⊗ preconditions, then ⊗ impact) over the
// fewest-edge walk from each entry, and keeps the best. The score is never
// below the rule's base: the weights raise a takeover that is easy to
// reach (an internet-facing workload, a leaked key, one hop), they never
// lower the fixed severity. ok is false when no entry reaches it.
func weigh(in *rules.Input, w *walks, targets []graph.NodeID, impact, base int) (score int, line string, ok bool) {
	best := -1
	if in.Graph == nil {
		return base, "", false
	}
	trees := w.all()
	for _, e := range slices.Sorted(maps.Keys(trees)) {
		for _, t := range targets {
			path, reached := trees[e].WalkTo(t)
			if !reached || t == e || len(path) == 0 {
				continue
			}
			f := scoring.Path(in.Graph, path, in.Entries[e].Exposure, impact, 1)
			if f.Score > best {
				best = f.Score
				line = "weighted: likelihood " + strconv.Itoa(f.Likelihood) + " (exposure " + strconv.Itoa(f.Exposure) + ", " +
					strconv.Itoa(len(path)) + " edges) ⊗ impact " + strconv.Itoa(f.Impact) + " = " + strconv.Itoa(f.Score) +
					" from " + in.EntryNode(e).Identity + "; floor " + strconv.Itoa(base)
			}
		}
	}
	if best < 0 {
		return base, "", false
	}
	return max(base, best), line, true
}

// weighHit applies weigh to a hit whose rule base is base: the hit's base
// becomes the weighted score, and the evidence says how it was reached.
func weighHit(in *rules.Input, w *walks, h *hit, targets []graph.NodeID, impact, base int) bool {
	if h.base != 0 {
		base = h.base
	}
	score, line, ok := weigh(in, w, targets, impact, base)
	if !ok {
		return false
	}
	h.base = score
	h.evidence = append(h.evidence, line)
	return true
}

// node: the graph node of a model ID; false without a graph (unit tests of
// a rule alone) or when the ID is not in it.
func node(in *rules.Input, id model.ID) (graph.NodeID, bool) {
	if in.Graph == nil {
		return 0, false
	}
	return in.Graph.Lookup(id)
}
