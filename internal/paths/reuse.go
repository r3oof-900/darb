package paths

import (
	"slices"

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
		set := paid(g, out, i)
		if within(parts(g, &out[i]), set) {
			continue // free already
		}
		for _, alt := range ways(g, out[i].Edge, opts) {
			if alt.Fix == out[i].Fix || alt.pending() || ex.skips(g, &alt) {
				continue
			}
			if within(parts(g, &alt), set) {
				out[i] = alt
				break
			}
		}
	}
	return out
}

// paid: the changes of every way but ws[skip].
func paid(g *graph.Graph, ws []Way, skip int) map[string]bool {
	set := map[string]bool{}
	for j := range ws {
		if j == skip {
			continue
		}
		for _, p := range parts(g, &ws[j]) {
			set[p] = true
		}
	}
	return set
}
