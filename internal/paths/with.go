package paths

import (
	"slices"
	"strconv"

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

// knownPart is one statement change a way needs: its side's own (n 0) or
// one of its With parts (n i+1). Each is a change of its own (item 45): the
// same statement in a side of two parts and in a side of one is one change.
type knownPart struct {
	name string
	cost int64
	n    int
}

// knownParts: the statement changes of a way, the first carrying the rest
// of the way's known cost (a surcharge too). A With part that changes no
// statement (a detach or a resolve only) has none.
func knownParts(g *graph.Graph, way *Way) []knownPart {
	if !way.HasKnown {
		return nil
	}
	if way.Fix < 0 {
		return []knownPart{{name: wayName(way, 0), cost: way.Known}}
	}
	fx := &g.Edge(way.Edge).Fixes[way.Fix]
	out := []knownPart{{name: changeName(fx, way, 0)}}
	main := way.Known
	for i := range fx.With {
		o := &fx.With[i]
		main -= o.Cost
		if len(o.Grants) == 0 && o.Kind != graph.FixNarrow && o.Kind != graph.FixRevoke {
			continue
		}
		out = append(out, knownPart{name: changeName(o, way, i+1), cost: o.Cost, n: i + 1})
	}
	out[0].cost = main
	return out
}

// partStep: the step of a way's known part k.
func partStep(g *graph.Graph, way *Way, side string, k *knownPart) Step {
	s := Step{Edge: way.Edge, Fix: way.Fix, Side: side, Cost: k.cost}
	if way.Fix < 0 {
		return s
	}
	fx := &g.Edge(way.Edge).Fixes[way.Fix]
	if k.n > 0 {
		fx = &fx.With[k.n-1]
		s.Side = fx.Side
	}
	s.Kind, s.Policy = fx.Kind, fx.Policy
	return s
}

// changeName: the statements a part narrows or revokes, by side and kind;
// a part that names no statement is its way's own.
func changeName(fx *graph.Fix, way *Way, n int) string {
	if len(fx.Grants) == 0 {
		return wayName(way, n)
	}
	key := "change " + fx.Side + "|" + fx.Kind
	for _, gr := range fx.Grants {
		key += "|" + gr.Policy + "#" + strconv.Itoa(gr.Statement)
	}
	return key
}

func wayName(way *Way, n int) string {
	return "way " + strconv.Itoa(int(way.Edge)) + "/" + strconv.Itoa(way.Fix) + "/" + strconv.Itoa(n)
}
