package posture

import (
	"slices"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// Rule IDs of catalog 2.4.0: host namespaces and administrator takeover.
const (
	HostNetwork       = "DARB-POST-011"
	ClusterAdminSA    = "DARB-POST-012"
	ReachableAWSAdmin = "DARB-POST-013"
)

// takeoverRules: rules about a workload leaving its own boundary (the
// host's network) or an administrator within reach.
func takeoverRules() []rules.Rule {
	return []rules.Rule{
		&rule{
			meta(HostNetwork, "Workload uses the node's network namespace",
				"With hostNetwork the pod shares the node's network stack: it reaches the instance metadata service even when the hop limit stops ordinary pods, sees the node's ports and traffic, and bypasses NetworkPolicy.",
				scoring.BaseHigh, []string{"T1611", "T1552.005"},
				[]rules.Reference{ref("Kubernetes › Pod Security Standards (Baseline: host namespaces)", "https://kubernetes.io/docs/concepts/security/pod-security-standards/")},
				[]string{"09_hostnetwork_imds/vulnerable"}, []string{"09_hostnetwork_imds/fixed"}),
			graph.High, hostNetwork,
		},
		&rule{
			meta(ClusterAdminSA, "Service account is bound to cluster-admin",
				"A ClusterRoleBinding gives a service account every verb on every resource in the cluster: whoever gets its token, from a pod that mounts it or a token Secret, controls the cluster, its Secrets and every workload's identity.",
				scoring.BaseHigh, []string{"T1078.001", "T1528"},
				[]rules.Reference{ref("Kubernetes › RBAC good practices (least privilege)", "https://kubernetes.io/docs/concepts/security/rbac-good-practices/")},
				[]string{"30_sa_token_secret/vulnerable"}, []string{"01_classic/vulnerable"}),
			graph.High, clusterAdminSA,
		},
		&rule{
			meta(ReachableAWSAdmin, "An entry point reaches an AWS administrator",
				"An IAM role or user that allows every action on every resource, with no permissions boundary, is reachable from an entry point (a workload's identity, role chaining, escalation or leaked keys): a compromise of the entry is a takeover of the account, data or not.",
				scoring.BaseHigh, []string{"T1078.004", "T1098"},
				[]rules.Reference{ref("IAM › Security best practices: apply least-privilege permissions", "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html")},
				[]string{"test:TestTakeoverRules/aws-admin"}, []string{"01_classic/vulnerable"}),
			graph.High, reachableAdmin,
		},
	}
}

func hostNetwork(in *rules.Input) []hit {
	var out []hit
	for _, w := range in.Inventory.Workloads {
		if !w.HostNetwork() {
			continue
		}
		kind, name := workloadKindName(w)
		where := &rules.Where{Resource: w.Identity(), Settings: []rules.WhereSetting{{
			Name: "hostNetwork", Value: "true", Want: "false", Block: *w.Source(),
			After: "hostNetwork: false", Lang: "yaml", Read: kubectlRead(w.Source(), kind, w.Namespace(), name),
		}}}
		out = append(out, hit{resource: w.Identity(), id: w.ID(), location: *w.Source(), evidence: []string{"hostNetwork: true at " + w.Source().String()}, where: where})
	}
	return out
}

// clusterAdminSA: a cluster-wide grant of every verb on every resource
// (model.ClusterAdmin) to a service account. A grant whose rules are not
// known is not one (no guess); groups and users are left to the
// administrators who hold them.
func clusterAdminSA(in *rules.Input) []hit {
	var out []hit
	seen := map[string]bool{}
	for _, g := range in.Inventory.RBAC {
		if g.Namespace != "" || g.Unresolved != "" || g.SubjectKind != "ServiceAccount" || !model.ClusterAdmin(g.Rules) {
			continue
		}
		id := model.K8sIdentity(g.Cluster, g.SubjectNamespace, "ServiceAccount", g.SubjectName)
		if seen[id] {
			continue
		}
		seen[id] = true
		role := g.RoleKind + "/" + g.RoleName
		if g.RoleName == "" {
			role = "EKS access policy"
		}
		where := &rules.Where{Resource: id, RBAC: []rules.WhereGrant{{RoleKind: g.RoleKind, RoleName: g.RoleName, Location: g.Source}}}
		out = append(out, hit{resource: id, id: model.NewID(model.KindK8sServiceAcct, id), location: g.Source,
			evidence: []string{"bound cluster-wide to " + role + " (every verb on every resource) at " + g.Source.String()}, where: where})
	}
	return out
}

// reachableAdmin: an IAM role or user marked administrator (allows "*" on
// "*" with no condition, no Deny and no boundary: access.markAdmins) that
// an entry point reaches; the evidence names the entries.
func reachableAdmin(in *rules.Input) []hit {
	reach := reachedFrom(in)
	var out []hit
	for n := range in.Graph.NumNodes() {
		node := in.Graph.Node(graph.NodeID(n))
		if node.Admin == "" || node.Kind != model.KindIAMRole && node.Kind != model.KindIAMUser {
			continue
		}
		entries := slices.Clone(reach[graph.NodeID(n)])
		entries = slices.DeleteFunc(entries, func(e string) bool { return e == node.Identity })
		if len(entries) == 0 {
			continue
		}
		slices.Sort(entries)
		entries = slices.Compact(entries)
		p := principal(in.Inventory, node.ID)
		ev := []string{node.Identity + " allows every action on every resource (no boundary)"}
		for _, e := range entries {
			ev = append(ev, "reachable_from: "+e)
		}
		where := &rules.Where{Resource: node.Identity, Reach: entries, Settings: []rules.WhereSetting{{
			Name: "Action / Resource", Value: "* / *", Want: "only the actions and resources the role needs", Block: *p.Source(),
		}}}
		out = append(out, hit{resource: node.Identity, id: node.ID, location: *p.Source(), evidence: ev, where: where})
	}
	slices.SortFunc(out, func(a, b hit) int {
		if a.resource < b.resource {
			return -1
		}
		if a.resource > b.resource {
			return 1
		}
		return 0
	})
	return out
}
