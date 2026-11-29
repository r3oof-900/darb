package model

import (
	"slices"
	"strings"
)

// ControlsServiceAccounts reports create on pods or pods/exec (a pod runs as any
// service account of its namespace; exec runs in one), create on
// serviceaccounts/token (mints a token for any audience), or impersonate on
// serviceaccounts; with wildcards (DESIGN.md §7.2).
func ControlsServiceAccounts(rules []RBACRule) bool {
	for _, r := range rules {
		if !hasRBAC(r.APIGroups, "") || len(r.ResourceNames) > 0 {
			continue
		}
		creates := hasRBAC(r.Verbs, "create") &&
			(hasRBAC(r.Resources, "pods") || hasRBAC(r.Resources, "pods/exec") || hasRBAC(r.Resources, "serviceaccounts/token"))
		if creates || hasRBAC(r.Verbs, "impersonate") && hasRBAC(r.Resources, "serviceaccounts") {
			return true
		}
	}
	return false
}

// ClusterAdmin reports every verb on every resource of every API group (the
// cluster-admin ClusterRole's rule).
func ClusterAdmin(rules []RBACRule) bool {
	return slices.ContainsFunc(rules, func(r RBACRule) bool {
		return slices.Contains(r.APIGroups, "*") && slices.Contains(r.Resources, "*") && slices.Contains(r.Verbs, "*") && len(r.ResourceNames) == 0
	})
}

func hasRBAC(list []string, v string) bool {
	return slices.Contains(list, v) || slices.Contains(list, "*")
}

// Groups every service account authenticates as (Kubernetes › Authenticating
// › Service account tokens): system:serviceaccounts,
// system:serviceaccounts:<namespace>, and system:authenticated.
const (
	GroupServiceAccounts = "system:serviceaccounts"
	GroupAuthenticated   = "system:authenticated"
)

// ServiceAccountInGroup reports whether every service account of namespace ns is a
// member of the RBAC group.
func ServiceAccountInGroup(group, ns string) bool {
	if group == GroupServiceAccounts || group == GroupAuthenticated {
		return true
	}
	rest, ok := strings.CutPrefix(group, GroupServiceAccounts+":")
	return ok && rest == ns
}

// GrantCovers reports whether an RBAC grant's subject is the service account
// ns/name, directly or through a group it belongs to.
func GrantCovers(g *RBACGrant, cluster, ns, name string) bool {
	if g.Cluster != cluster {
		return false
	}
	switch g.SubjectKind {
	case "ServiceAccount":
		return g.SubjectNamespace == ns && g.SubjectName == name
	case "Group":
		return ServiceAccountInGroup(g.SubjectName, ns)
	}
	return false
}
