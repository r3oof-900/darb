package access

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/arn"
	"github.com/r3oof-900/darb/internal/eval/match"
	"github.com/r3oof-900/darb/internal/model"
)

// ExactReaders returns the role and user ARNs an Allow statement of a bucket
// policy names exactly (not "*", not an account) for s3:GetObject on the
// bucket's objects: a likely-intended pair (item 9).
func ExactReaders(st *model.Statement, bucketARN string) []string {
	spec, negated := st.Principal()
	actions, notAction := st.Actions()
	resources, notResource := st.Resources()
	if st.Effect() != model.EffectAllow || spec == nil || negated || spec.Wildcard() || notAction || notResource ||
		match.Action(actions, "s3:GetObject") != model.True ||
		!slices.ContainsFunc(resources, func(r string) bool { return arn.Compile(r, arn.Resource).Match(bucketARN + "/object") }) {
		return nil
	}
	var out []string
	for _, ref := range spec.Refs() {
		v := ref.Value
		if ref.Type == model.PrincipalAWS && !strings.Contains(v, "*") && (strings.Contains(v, ":role/") || strings.Contains(v, ":user/")) {
			out = append(out, v)
		}
	}
	return out
}
