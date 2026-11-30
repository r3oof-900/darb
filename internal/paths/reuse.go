package paths

import (
	"slices"
	"strconv"

	"github.com/r3oof-900/darb/internal/graph"
)

// reuse (item 40): a chosen way whose edge another of its ways breaks
// with changes the cut already makes (a detach group or a statement
// change it pays for) takes that way instead, at no extra cost. The
// network keeps one arc per change and phase of the search, so a change
// made before an escalation can be paid again after it (a principal and
// its synthetic twin); the price counts it once, and so does the cut.
func reuse(g *graph.Graph, ws []Way, opts *Options, ex *exclude) []Way {
	out := slices.Clone(ws)
	for i := range out {
		groups, changes := paid(g, out, i)
		for _, alt := range ways(g, out[i].Edge, opts) {
			if alt.Edge != out[i].Edge || alt.Fix == out[i].Fix || alt.pending() || ex.skips(g, &alt) ||
				len(alt.Detach) == 0 && (!alt.HasKnown || knownChange(g, &alt) == "") {
				continue
			}
			covered := !alt.HasKnown || changes[knownChange(g, &alt)]
			for _, d := range alt.Detach {
				covered = covered && groups[d.Group]
			}
			if covered && !free(g, &out[i], groups, changes) {
				out[i] = alt
				break
			}
		}
	}
	return out
}

// paid: the detach groups and statement changes of every way but ws[skip].
func paid(g *graph.Graph, ws []Way, skip int) (groups, changes map[string]bool) {
	groups, changes = map[string]bool{}, map[string]bool{}
	for j := range ws {
		if j == skip {
			continue
		}
		for _, d := range ws[j].Detach {
			groups[d.Group] = true
		}
		if key := knownChange(g, &ws[j]); key != "" && ws[j].HasKnown {
			changes[key] = true
		}
	}
	return groups, changes
}

// free: the way costs nothing beyond what the others pay already.
func free(g *graph.Graph, w *Way, groups, changes map[string]bool) bool {
	if w.pending() {
		return false
	}
	if w.HasKnown && !changes[knownChange(g, w)] {
		return false
	}
	for _, d := range w.Detach {
		if !groups[d.Group] {
			return false
		}
	}
	return true
}

// knownChange: the statements a way's own change narrows or revokes; ""
// when it names none (priced by Options.Cost, or a fact side).
func knownChange(g *graph.Graph, w *Way) string {
	if w.Fix < 0 {
		return ""
	}
	fx := &g.Edge(w.Edge).Fixes[w.Fix]
	if len(fx.Grants) == 0 {
		return ""
	}
	key := fx.Side + "|" + fx.Kind
	for _, gr := range fx.Grants {
		key += "|" + gr.Policy + "#" + strconv.Itoa(gr.Statement)
	}
	for i := range fx.With { // a side of two parts is its own change (item 32)
		key += "|with " + fx.With[i].Side + "|" + fx.With[i].Kind
		for _, gr := range fx.With[i].Grants {
			key += "|" + gr.Policy + "#" + strconv.Itoa(gr.Statement)
		}
	}
	return key
}
