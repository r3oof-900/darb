package posture

import (
	"maps"
	"slices"
	"strings"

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
	IAMClusterAdmin   = "DARB-POST-015"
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
			metaV(ClusterAdminSA, "1.1.0", "Service account is bound to cluster-admin",
				"A ClusterRoleBinding gives a service account every verb on every resource in the cluster: whoever gets its token, from a pod that mounts it or a token Secret, controls the cluster, its Secrets and every workload's identity. Weighted (rule 1.1.0, SCORING.md 2.1): when an entry point reaches it, the score is the path formula over the fewest-edge walk from the best entry at impact 1000, never below high 600.",
				scoring.BaseHigh, []string{"T1078.001", "T1528"},
				[]rules.Reference{ref("Kubernetes › RBAC good practices (least privilege)", "https://kubernetes.io/docs/concepts/security/rbac-good-practices/")},
				[]string{"30_sa_token_secret/vulnerable"}, []string{"01_classic/vulnerable"}),
			graph.High, clusterAdminSA,
		},
		&rule{
			metaV(ReachableAWSAdmin, "1.1.0", "An entry point reaches an AWS administrator",
				"An IAM role or user that allows every action on every resource, with no permissions boundary, is reachable from an entry point (a workload's identity, role chaining, escalation or leaked keys): a compromise of the entry is a takeover of the account, data or not. Weighted (rule 1.1.0, SCORING.md 2.1): when an entry point reaches it, the score is the path formula over the fewest-edge walk from the best entry at impact 1000, never below high 600.",
				scoring.BaseHigh, []string{"T1078.004", "T1098"},
				[]rules.Reference{ref("IAM › Security best practices: apply least-privilege permissions", "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html")},
				[]string{"test:TestTakeoverRules/aws-admin"}, []string{"01_classic/vulnerable"}),
			graph.High, reachableAdmin,
		},
		&rule{
			metaV(IAMClusterAdmin, "1.1.0", "IAM identity is a Kubernetes cluster administrator",
				"An IAM role or user is mapped to system:masters (aws-auth), holds the EKS access policy AmazonEKSClusterAdminPolicy cluster-wide, or is mapped to a group bound cluster-wide to every verb on every resource: whoever can act as that identity in AWS controls the cluster, its Secrets and every workload's identity. Weighted (rule 1.1.0, SCORING.md 2.1): when an entry point reaches it, the score is the path formula over the fewest-edge walk from the best entry at impact 1000, never below high 600.",
				scoring.BaseHigh, []string{"T1078.004", "T1078.001"},
				[]rules.Reference{
					ref("Amazon EKS › Grant IAM users and roles access to Kubernetes APIs", "https://docs.aws.amazon.com/eks/latest/userguide/grant-k8s-access.html"),
					ref("Amazon EKS › Access policy permissions", "https://docs.aws.amazon.com/eks/latest/userguide/access-policy-permissions.html"),
				},
				[]string{"40_iam_cluster_admin/vulnerable"}, []string{"40_iam_cluster_admin/fixed"}),
			graph.High, iamClusterAdmin,
		},
	}
}

// iamClusterAdmin: an IAM principal that is a cluster administrator through
// a mapping (aws-auth or an access entry) to system:masters or to a group
// bound cluster-wide to cluster-admin, or through a cluster-wide access
// policy with every verb on every resource. One hit per principal; the
// evidence names each cluster and how. A grant whose rules are unresolved
// is not one (no guess).
func iamClusterAdmin(in *rules.Input) []hit {
	why, where := clusterAdminIAM(in.Inventory)
	w := walksOf(in)
	var out []hit
	for _, arn := range slices.Sorted(maps.Keys(why)) {
		kind := model.KindIAMRole
		if strings.Contains(arn, ":user/") {
			kind = model.KindIAMUser
		}
		src := where[arn]
		h := hit{
			resource: arn, id: model.NewID(kind, arn), location: src, evidence: why[arn],
			where: &rules.Where{Resource: arn, Settings: []rules.WhereSetting{{
				Name: "Kubernetes access", Value: "cluster-admin", Want: "only the namespaces and verbs the identity needs", Block: src,
			}}},
		}
		if n, ok := node(in, h.id); ok {
			weighHit(in, w, &h, []graph.NodeID{n}, ImpactAdmin, scoring.BaseHigh)
		}
		out = append(out, h)
	}
	return out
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
	w := walksOf(in)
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
		h := hit{
			resource: id, id: model.NewID(model.KindK8sServiceAcct, id), location: g.Source,
			evidence: []string{"bound cluster-wide to " + role + " (every verb on every resource) at " + g.Source.String()}, where: where,
		}
		if n, ok := node(in, h.id); ok {
			weighHit(in, w, &h, []graph.NodeID{n}, ImpactAdmin, scoring.BaseHigh)
		}
		out = append(out, h)
	}
	return out
}

// reachableAdmin: an IAM role or user marked administrator (allows "*" on
// "*" with no condition, no Deny and no boundary: access.markAdmins) that
// an entry point reaches; the evidence names the entries.
func reachableAdmin(in *rules.Input) []hit {
	reach := reachedFrom(in)
	w := walksOf(in)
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
		h := hit{resource: node.Identity, id: node.ID, location: *p.Source(), evidence: ev, where: where}
		weighHit(in, w, &h, []graph.NodeID{graph.NodeID(n)}, ImpactAdmin, scoring.BaseHigh)
		out = append(out, h)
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

// clusterAdminIAM: for each IAM principal ARN that is a cluster
// administrator, how (one line per cluster and way) and the first source
// that says so.
func clusterAdminIAM(inv *model.Inventory) (why map[string][]string, where map[string]model.SourceLocation) {
	why, where = map[string][]string{}, map[string]model.SourceLocation{}
	add := func(arn, line string, src model.SourceLocation) {
		if !slices.Contains(why[arn], line) {
			why[arn] = append(why[arn], line)
		}
		if _, ok := where[arn]; !ok {
			where[arn] = src
		}
	}
	adminGroups := map[string]bool{} // cluster|group
	for _, g := range inv.RBAC {
		if g.Namespace != "" || g.Unresolved != "" || !model.ClusterAdmin(g.Rules) {
			continue
		}
		switch g.SubjectKind {
		case "Group":
			adminGroups[g.Cluster+"|"+g.SubjectName] = true
		case model.SubjectIAMPrincipal:
			add(g.SubjectName, "holds a cluster-wide access policy with every verb on every resource in "+g.Cluster+" at "+g.Source.String(), g.Source)
		}
	}
	for _, m := range inv.Mappings {
		for _, grp := range m.Groups {
			if grp == "system:masters" || adminGroups[m.Cluster+"|"+grp] {
				add(m.PrincipalARN, "mapped to group "+grp+" (cluster-admin) in "+m.Cluster+" at "+m.Source.String(), m.Source)
			}
		}
	}
	return why, where
}
