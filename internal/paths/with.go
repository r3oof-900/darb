package paths

import (
	"slices"

	"github.com/r3oof-900/darb/internal/graph"
)

// withParts adds to a way the parts of its side that must change too
// (graph.Fix.With, item 32: one account's identity and resource policies,
// each granting alone): one side, priced at their sum.
func withParts(w *Way, fx *graph.Fix) Way {
	for i := range fx.With {
		o := &fx.With[i]
		w.Known += o.Cost
		w.Detach, w.Resolve = append(slices.Clone(w.Detach), o.Detach...), append(slices.Clone(w.Resolve), o.Resolve...)
	}
	return *w
}

// knownSteps: a way's own change as steps, one per part that must change
// (item 32); the first carries the rest of the way's cost, a surcharge too.
func knownSteps(g *graph.Graph, way *Way, side string) []Step {
	s := Step{Edge: way.Edge, Fix: way.Fix, Side: side, Cost: way.Known}
	if way.Fix < 0 {
		return []Step{s}
	}
	fx := &g.Edge(way.Edge).Fixes[way.Fix]
	s.Kind, s.Policy = fx.Kind, fx.Policy
	out := []Step{s}
	for i := range fx.With {
		o := &fx.With[i]
		out[0].Cost -= o.Cost
		out = append(out, Step{Edge: way.Edge, Fix: way.Fix, Side: o.Side, Kind: o.Kind, Policy: o.Policy, Cost: o.Cost})
	}
	return out
}
