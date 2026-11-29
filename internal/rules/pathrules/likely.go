package pathrules

import (
	"slices"

	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
)

// likely names the likely-intended pairs (item 9) the finding's paths go
// through, once each, in path order: their reads were not cut.
func likely(in *rules.Input, ps []paths.Path, f *rules.Finding) {
	for _, path := range ps {
		for _, id := range path {
			li, ok := in.LikelyIntended[id]
			if ok && !slices.ContainsFunc(f.LikelyIntended, func(x rules.LikelyIntended) bool {
				return x.Principal == li.Principal && x.Resource == li.Resource
			}) {
				f.LikelyIntended = append(f.LikelyIntended, li)
			}
		}
	}
}
