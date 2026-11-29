package access

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/scoring"
)

// RBAC bind and escalate (item 22; Kubernetes › Using RBAC Authorization ›
// Privilege escalation prevention and bootstrapping). The API server lets a
// subject create or update a (Cluster)RoleBinding only to a role whose
// permissions it already holds, unless it may bind that role; and create or
// update a role only with permissions it holds, unless it may escalate.
//
//   - bind: bind on clusterroles (every name, or cluster-admin) and create,
//     update or patch on clusterrolebindings (a cluster-wide grant: the whole
//     cluster) or rolebindings (its namespace; every namespace for a
//     cluster-wide grant): the subject binds cluster-admin to itself.
//   - escalate: escalate and update or patch on the kind of its own role
//     (clusterroles for a ClusterRoleBinding, roles for a RoleBinding to a
//     Role), every name or its own: it rewrites that role to anything, in
//     the binding's scope.
//
// Either way the subject becomes an admin of the scope: a synthetic subject
// (KindK8sRBACEscalated, keeping its identity) with every verb on every
// resource there, reached by CAN_ESCALATE[rbac-bind] or [rbac-escalate],
// whose one side is the RBAC rule (rbac, revoke, 5). Binding only named
// roles is an escalation of unknown reach unless every name is a role known
// to give nothing (view): their rules are not modelled, so the edge is
// UNKNOWN at the worst case, an admin. Binding Roles (namespaced) is UNKNOWN
// the same way: the Roles of the namespace are not modelled.

const rbacGroup = "rbac.authorization.k8s.io"

// rbacEscalations adds the escalations of every resolved grant.
func (b *builder) rbacEscalations() {
	for _, g := range b.inv.RBAC {
		if g.Unresolved != "" || model.ClusterAdmin(g.Rules) {
			continue // unknown rules: its other edges are UNKNOWN already; an admin of its scope gains nothing
		}
		for _, x := range escalationsOf(g) {
			for _, from := range b.grantSubjects(g) {
				b.escalate(from, g, x)
			}
		}
	}
}

// rbacGrants: the input's grants and those the escalations give.
func (b *builder) rbacGrants() []*model.RBACGrant { return slices.Concat(b.inv.RBAC, b.extraRBAC) }

// escalation is one way a grant lets its subject make itself an admin.
type escalation struct {
	sub   string // graph.SubRBACBind or SubRBACEscalate
	scope string // a namespace; "" the whole cluster
	how   string // the evidence
	// unknown: why the reach is unknown ("" when it is an admin of scope).
	unknown string
}

func escalationsOf(g *model.RBACGrant) []escalation {
	var out []escalation
	if x, ok := bindOf(g); ok {
		out = append(out, x)
	}
	if x, ok := escalateOf(g); ok {
		out = append(out, x)
	}
	return out
}

// bindOf: bind on a role and the right to write a binding.
func bindOf(g *model.RBACGrant) (escalation, bool) {
	// A cluster-wide grant writing clusterrolebindings binds for the whole
	// cluster; writing rolebindings, in its namespace ("" for a
	// cluster-wide grant: every namespace, the same reach).
	crb := g.Namespace == "" && rbacAllows(g.Rules, "clusterrolebindings", "", "create", "update", "patch")
	rb := rbacAllows(g.Rules, "rolebindings", "", "create", "update", "patch")
	if !crb && !rb {
		return escalation{}, false
	}
	x := escalation{sub: graph.SubRBACBind, scope: g.Namespace}
	names, anyName := bindable(g.Rules, "clusterroles")
	switch {
	case anyName || slices.Contains(names, "cluster-admin"):
		x.how = "may bind cluster-admin to itself"
	case len(names) > 0 && !onlyHarmless(names):
		x.how = "may bind the ClusterRoles " + strings.Join(names, ", ") + " to itself"
		x.unknown = "the rules of the ClusterRoles it may bind (" + strings.Join(names, ", ") + ") are not modelled"
	default:
		roleNames, anyRole := bindable(g.Rules, "roles")
		if !rb || !anyRole && len(roleNames) == 0 {
			return escalation{}, false
		}
		x.how = "may bind Roles of its namespace to itself"
		x.unknown = "the Roles it may bind are not modelled"
	}
	return x, true
}

// escalateOf: escalate and update or patch on its own role.
func escalateOf(g *model.RBACGrant) (escalation, bool) {
	resource := ""
	switch {
	case g.Namespace == "" && g.RoleKind == "ClusterRole":
		resource = "clusterroles"
	case g.Namespace != "" && g.RoleKind == "Role":
		resource = "roles"
	default:
		return escalation{}, false // a RoleBinding cannot grant writes to a ClusterRole
	}
	if !rbacAllows(g.Rules, resource, g.RoleName, "escalate") || !rbacAllows(g.Rules, resource, g.RoleName, "update", "patch") {
		return escalation{}, false
	}
	return escalation{sub: graph.SubRBACEscalate, scope: g.Namespace, how: "may escalate and update its own " + g.RoleKind + " " + g.RoleName}, true
}

// rbacAllows: one of verbs on resource of the RBAC API group, for name (""
// for every name: then a rule limited to names does not count).
func rbacAllows(rules []model.RBACRule, resource, name string, verbs ...string) bool {
	return slices.ContainsFunc(rules, func(r model.RBACRule) bool {
		if !hasAny(r.APIGroups, rbacGroup) || !hasAny(r.Resources, resource) || !slices.ContainsFunc(verbs, func(v string) bool { return hasAny(r.Verbs, v) }) {
			return false
		}
		return len(r.ResourceNames) == 0 || name != "" && slices.Contains(r.ResourceNames, name)
	})
}

// bindable: the names of resource the rules may bind; any when a rule
// names none.
func bindable(rules []model.RBACRule, resource string) (names []string, anyName bool) {
	for _, r := range rules {
		if !hasAny(r.APIGroups, rbacGroup) || !hasAny(r.Resources, resource) || !hasAny(r.Verbs, "bind") {
			continue
		}
		if len(r.ResourceNames) == 0 {
			return nil, true
		}
		names = append(names, r.ResourceNames...)
	}
	slices.Sort(names)
	return slices.Compact(names), false
}

// onlyHarmless: every name is the built-in view ClusterRole, which reads
// no Secret and creates nothing (Kubernetes › User-facing roles).
func onlyHarmless(names []string) bool {
	return !slices.ContainsFunc(names, func(n string) bool { return n != "view" })
}

func hasAny(list []string, v string) bool {
	return slices.Contains(list, v) || slices.Contains(list, "*")
}

// escalate adds the synthetic admin of x's scope and the edge to it.
func (b *builder) escalate(from model.ID, g *model.RBACGrant, x escalation) {
	scope := x.scope
	if scope == "" {
		scope = "cluster"
	}
	identity := b.g.NodeOf(b.node(from)).Identity
	to := model.NewID(model.KindK8sRBACEscalated, identity+"|"+x.sub+"|"+scope)
	b.g.Node(to, model.KindK8sRBACEscalated, identity)
	if scope == "cluster" {
		b.g.SetAdmin(to, identity) // an admin of the cluster (item 26); of one namespace, not
	}
	d := &eval.Decision{Verdict: eval.Allow}
	if x.unknown != "" {
		d.Verdict = eval.Unknown
	}
	b.edge(from, to, graph.CanEscalate, x.sub, d, func(e *graph.Edge) {
		e.Evidence = []string{"RBAC " + g.Source.String() + " " + x.how + " (admin of " + scope + ")"}
		if x.unknown != "" {
			e.Evidence = append(e.Evidence, x.unknown)
		}
		e.Fixes = []graph.Fix{{
			Side: graph.SideRBAC, Kind: graph.FixRevoke, Policy: "RBAC " + g.Source.String(),
			Cost: scoring.FixCost(graph.CanEscalate, x.sub, graph.SideRBAC, graph.FixRevoke),
		}}
	})
	admin := &model.RBACGrant{
		Cluster: g.Cluster, Namespace: x.scope, SubjectKind: "Escalated",
		Rules: []model.RBACRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}, Source: g.Source,
	}
	b.escalated[admin] = to
	b.extraRBAC = append(b.extraRBAC, admin)
	b.rbacFrom(to, admin)
}
