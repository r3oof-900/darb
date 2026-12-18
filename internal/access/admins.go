package access

import (
	"slices"

	"github.com/r3oof-900/darb/internal/model"
)

// Administrators (item 26, SCORING.md 1.5): a path that takes over one
// scores at least 450. An administrator is
//   - an unrestricted synthetic principal ("any permission", the account
//     root) that no permissions boundary limits;
//   - a real role or user whose identity policies allow "*" on "*" (with
//     no condition) and hold no Deny statement, with no permissions
//     boundary (AdministratorAccess alone);
//   - a Kubernetes subject bound, cluster-wide, to every verb on every
//     resource (cluster-admin), or one that escalated to that cluster-wide
//     (escalate marks it). An admin of one namespace is not one.

// markAdmins marks the administrators among the graph's nodes.
func (b *builder) markAdmins() {
	for _, p := range slices.Concat(b.inv.Principals, b.order) {
		if _, bounded := b.boundaries[p.ID()]; bounded {
			continue
		}
		if unrestricted(p.Kind()) || (p.Kind() == model.KindIAMRole || p.Kind() == model.KindIAMUser) && allowsEverything(b.policies[p.ID()]) {
			b.g.SetAdmin(p.ID(), p.Identity())
		}
	}
	for _, g := range b.inv.RBAC {
		if g.Namespace != "" || g.Unresolved != "" || !model.ClusterAdmin(g.Rules) {
			continue
		}
		for _, id := range b.grantSubjects(g) {
			if n, ok := b.g.Lookup(id); ok {
				b.g.SetAdmin(id, b.g.NodeOf(n).Identity)
			}
		}
	}
}

// allowsEverything: an Allow of "*" on "*" with no condition, and no known
// Deny in any of the documents (a Deny limits the administrator; an unknown
// one is taken as the worst case, denying nothing; an unresolved Allow
// value is no "*").
func allowsEverything(docs []*model.PolicyDocument) bool {
	all := false
	for _, d := range docs {
		for _, s := range d.Statements() {
			actions, notAction := s.Actions()
			resources, notResource := s.Resources()
			if s.Effect() == model.EffectDeny {
				// An unknown Deny (a managed policy missing from the
				// snapshot) is scored as the worst case: it may deny
				// nothing, so the administrator stands (DESIGN.md 6.2).
				if model.AnyUnresolved(actions) || model.AnyUnresolved(resources) {
					continue
				}
				return false
			}
			if !notAction && !notResource && len(s.Conditions()) == 0 &&
				slices.Contains(actions, "*") && slices.Contains(resources, "*") {
				all = true
			}
		}
	}
	return all
}
