package access

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/arn"
	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/eval/match"
	"github.com/r3oof-900/darb/internal/model"
)

// Escalations an unrestricted node gains nothing from (item 25, measured
// after item 32: 10 admins x 500 roles took 57 s and 796 205 edges, almost
// all from each role's "any permission" node to every other role). A
// principal whose identity allows everything in its account, with no
// permissions boundary (a synthetic "any permission" node, the account
// root), already does all a same-account role or user does, unless
// something singles that principal out. So no CAN_ESCALATE or ASSUMES is
// built from it to a plain one: every path through such an edge is
// dominated by the path that stays on the unrestricted node.
//
// A principal is plain when nothing names it: no Principal element and no
// condition value of any policy in the input (resource, trust, key,
// boundary, identity, a KMS grant, a stored policy version), no Kubernetes
// mapping, no Pod Identity association. A key policy naming a role but not
// delegating to the account, a Deny NotPrincipal, a cross-account grant, an
// aws-auth entry all name it. A condition on a tag anywhere turns the
// pruning off (principal tags could single anyone out).

// plainPrincipals: the identities nothing in the input names; nil when a
// tag condition anywhere turns the pruning off.
func plainPrincipals(inv *model.Inventory) map[string]bool {
	named, tags := namedInPolicies(inv)
	if tags {
		return nil
	}
	for _, m := range inv.Mappings {
		named[m.PrincipalARN] = true
	}
	for _, a := range inv.PodIdentity {
		named[a.RoleARN], named[a.TargetRoleARN] = true, true
	}
	patterns := wildcards(named)
	plain := map[string]bool{}
	for _, p := range inv.Principals {
		id := p.Identity()
		if !named[id] && !slices.ContainsFunc(patterns, func(pt arn.Pattern) bool { return pt.Match(id) }) {
			plain[id] = true
		}
	}
	return plain
}

// namedInPolicies: every Principal value and condition value of every
// policy of the input, and whether a condition tests a tag.
func namedInPolicies(inv *model.Inventory) (named map[string]bool, tags bool) {
	named = map[string]bool{}
	for _, d := range allDocuments(inv) {
		for _, st := range d.Statements() {
			if spec, _ := st.Principal(); spec != nil {
				for _, r := range spec.Refs() {
					named[r.Value] = true
				}
			}
			for _, c := range st.Conditions() {
				tags = tags || strings.Contains(strings.ToLower(c.Key()), "tag")
				for _, v := range c.Values() {
					named[v] = true
				}
			}
		}
	}
	return named, tags
}

// allDocuments: every policy of the input: attached (identity, resource,
// KMS grants, SCPs and RCPs when collected), boundaries, trusts, and the
// stored versions of managed policies.
func allDocuments(inv *model.Inventory) []*model.PolicyDocument {
	var out []*model.PolicyDocument
	for _, ap := range slices.Concat(inv.Policies, inv.Boundaries) {
		out = append(out, ap.Doc)
	}
	for _, t := range inv.Trusts {
		if t.Policy() != nil {
			out = append(out, t.Policy())
		}
	}
	for _, mp := range inv.ManagedPolicies {
		out = append(out, mp.Others...)
	}
	return out
}

// wildcards: the named values with a wildcard, as patterns. "*", an
// account ID and an account root name every principal alike: they single
// none out and are left out.
func wildcards(named map[string]bool) []arn.Pattern {
	var out []arn.Pattern
	for v := range named {
		if v == "*" || arn.IsAccountID(v) || strings.HasSuffix(v, ":root") || !strings.ContainsAny(v, "*?") {
			continue
		}
		out = append(out, arn.Compile(v, arn.Plain))
	}
	return out
}

// dominatedEscalation: src gains nothing from escalating to dst (see above).
func (b *builder) dominatedEscalation(src, dst *model.Principal) bool {
	// Only a node nothing after which is cuttable (SCORING.md §4.2): the
	// cut is then always before it, and covers the paths through dst as
	// those through the node itself. A real administrator does not
	// qualify: a cut after it (a Deny scoped to one of its edges) would
	// leave its route through dst (the equivalence test found it).
	if b.plain == nil || src.Identity() == dst.Identity() || !unrestricted(src.Kind()) ||
		src.Account() != dst.Account() || !b.plain[dst.Identity()] {
		return false
	}
	_, bounded := b.boundaries[src.ID()]
	if orig := b.byARN[src.Identity()]; orig != nil {
		_, ob := b.boundaries[orig.ID()]
		bounded = bounded || ob
	}
	return !bounded
}

// mayAllow: whether any Allow statement of the set's identity or resource
// policies can match the action, ignoring resources and conditions (which
// only narrow). When none can, the evaluation is an implicit deny whatever
// the request: boundaries, SCPs and RCPs never grant. It spares building
// the request context, the bulk of an evaluation (item 25).
func mayAllow(set *eval.PolicySet, action string) bool {
	for _, d := range slices.Concat(set.Identity, set.Resource) {
		for _, st := range d.Statements() {
			if st.Effect() != model.EffectAllow {
				continue
			}
			actions, not := st.Actions()
			m := match.Action(actions, action)
			if !not && m != model.False || not && m != model.True {
				return true
			}
		}
	}
	return false
}

// namesDirectly: whether a trust policy could grant principal by itself,
// with no identity permission: an Allow whose Principal is "*", the
// principal's ARN or a pattern matching it, or a NotPrincipal. A trust
// that names only accounts delegates to IAM: the principal's own identity
// policy must then allow sts:AssumeRole (IAM User Guide › Policy
// evaluation logic › Cross-account and same-account requests).
func namesDirectly(trust *model.PolicyDocument, principal string) bool {
	for _, st := range trust.Statements() {
		if st.Effect() != model.EffectAllow {
			continue
		}
		spec, not := st.Principal()
		if spec == nil || not || spec.Wildcard() {
			return true
		}
		for _, r := range spec.Refs() {
			if r.Type == model.PrincipalAWS && (r.Value == "*" || r.Value == principal || arn.Compile(r.Value, arn.Plain).Match(principal)) {
				return true
			}
		}
	}
	return false
}

// identityMay: mayAllow on src's identity policies, once per principal and
// action.
func (b *builder) identityMay(src *model.Principal, action string) bool {
	if b.opts.Unoptimized {
		return true // evaluate everything (the equivalence test)
	}
	key := string(src.ID()) + "|" + action
	if v, ok := b.may[key]; ok {
		return v
	}
	v := mayAllow(&eval.PolicySet{Identity: b.policies[src.ID()]}, action)
	b.may[key] = v
	return v
}

// trustNames: namesDirectly, with a trust that names only accounts (most
// do: the account root) known once for every principal.
func (b *builder) trustNames(trust *model.PolicyDocument, principal string) bool {
	if b.opts.Unoptimized {
		return true
	}
	accountsOnly, ok := b.accountsOnly[trust]
	if !ok {
		accountsOnly = !namesDirectly(trust, "") && !slices.ContainsFunc(trust.Statements(), namesNonAccount)
		b.accountsOnly[trust] = accountsOnly
	}
	return !accountsOnly && namesDirectly(trust, principal)
}

// namesNonAccount: an Allow naming an AWS principal other than an account
// (a role, a user, a pattern).
func namesNonAccount(st *model.Statement) bool {
	spec, _ := st.Principal()
	if st.Effect() != model.EffectAllow || spec == nil {
		return false
	}
	return slices.ContainsFunc(spec.Refs(), func(r model.PrincipalRef) bool {
		return r.Type == model.PrincipalAWS && !arn.IsAccountID(r.Value) && !strings.HasSuffix(r.Value, ":root")
	})
}
