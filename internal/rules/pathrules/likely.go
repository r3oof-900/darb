package pathrules

import (
	"slices"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
)

// annotate adds what follows from the cut: the likely-intended pairs, and
// whether the cut leaves a path (it must not).
func annotate(in *rules.Input, p *paths.Pair, s *selection, r *paths.Result, f *rules.Finding) {
	likely(in, s.paths, r, f)
	verifyCut(in, p, s, r, f)
	if f.Truncated {
		f.TruncatedDetail = paths.TruncationDetail(in.Cuts.MaxPaths, in.Cuts.MaxDepth)
	}
}

// listingCapped (item 36): a finding is truncated only when the paths it
// lists reached paths.max_per_pair. The pair's listing counts every path,
// the dominated escalations a direct finding does not show included, so a
// pair can stop at the cap while its finding lists one path; that is the
// pair's note (paths-truncated), not the finding's. A pair cut at
// paths.max_depth is the note only: its deeper paths are longer than
// every one listed.
func listingCapped(in *rules.Input, p *paths.Pair, listed int) bool {
	return p.Truncated && in.Cuts != nil && listed >= in.Cuts.MaxPaths
}

// verifyCut (item 32): once the cut's edges are gone (with the edges its
// changes also break), no path of the finding's selection may be left from
// the entry to the jewel. One left is a darb bug: the finding says so and
// its fix is not to be trusted. The cut is computed on every state the
// entry reaches, not on the paths listed, so this never fires by design.
func verifyCut(in *rules.Input, p *paths.Pair, s *selection, r *paths.Result, f *rules.Finding) {
	if !r.Finite {
		return
	}
	broken := map[graph.EdgeID]bool{}
	for _, w := range r.Ways {
		broken[w.Edge] = true
	}
	for _, e := range r.Shared {
		broken[e] = true
	}
	f.CutIncomplete = !paths.Breaks(in.Graph, p.Entry, p.Jewel, &s.sel, broken)
	f.CutRedundant = paths.Redundant(in.Graph, p.Entry, p.Jewel, &s.sel, cutOptions(in), r.Ways)
}

// likely names the likely-intended pairs (item 9) the finding's paths go
// through, once each, in path order, and whether its cut takes one (the
// read is dear, never uncuttable: review of #17).
func likely(in *rules.Input, ps []paths.Path, r *paths.Result, f *rules.Finding) {
	same := func(a, b rules.LikelyIntended) bool { return a.Principal == b.Principal && a.Resource == b.Resource }
	for _, path := range ps {
		for _, id := range path {
			li, ok := in.LikelyIntended[id]
			if ok && !slices.ContainsFunc(f.LikelyIntended, func(x rules.LikelyIntended) bool { return same(x, li) }) {
				f.LikelyIntended = append(f.LikelyIntended, li)
			}
		}
	}
	for _, w := range r.Ways {
		cut, ok := in.LikelyIntended[w.Edge]
		for i := range f.LikelyIntended {
			if ok && same(f.LikelyIntended[i], cut) {
				f.LikelyIntended[i].Cut = true
			}
		}
	}
}
