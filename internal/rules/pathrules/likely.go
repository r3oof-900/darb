package pathrules

import (
	"slices"

	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
)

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
