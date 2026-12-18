package posture

import (
	"testing"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

func TestTakeoverRules(t *testing.T) {
	t.Run("host-network", func(t *testing.T) {
		on := model.NewWorkload(&model.WorkloadInput{Cluster: "prod", Namespace: "ns", Kind: "DaemonSet", Name: "agent", ServiceAccount: "agent", HostNetwork: true})
		in := &rules.Input{Inventory: &model.Inventory{Workloads: []*model.Workload{on, workload("plain", false, model.True)}}}
		fs := run(t, HostNetwork, in)
		if len(fs) != 1 || fs[0].Resource != "k8s:prod/ns/DaemonSet/agent" || fs[0].Factors.Score != 600 || fs[0].Where == nil || fs[0].Where.Settings[0].Want != "false" {
			t.Errorf("%+v", fs)
		}
	})
	t.Run("cluster-admin", func(t *testing.T) {
		all := []model.RBACRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}
		inv := &model.Inventory{RBAC: []*model.RBACGrant{
			{Cluster: "prod", SubjectKind: "ServiceAccount", SubjectNamespace: "kube-system", SubjectName: "scanner", Rules: all, RoleKind: "ClusterRole", RoleName: "cluster-admin"},
			{Cluster: "prod", SubjectKind: "ServiceAccount", SubjectNamespace: "kube-system", SubjectName: "scanner", Rules: all, RoleKind: "ClusterRole", RoleName: "admin-copy"},
			{Cluster: "prod", Namespace: "ns", SubjectKind: "ServiceAccount", SubjectNamespace: "ns", SubjectName: "ns-admin", Rules: all, RoleKind: "Role", RoleName: "all"},
			{Cluster: "prod", SubjectKind: "ServiceAccount", SubjectNamespace: "ns", SubjectName: "unknown", Unresolved: "role missing", RoleKind: "ClusterRole", RoleName: "gone"},
			{Cluster: "prod", SubjectKind: "Group", SubjectName: "system:masters", Rules: all, RoleKind: "ClusterRole", RoleName: "cluster-admin"},
			{Cluster: "prod", SubjectKind: "ServiceAccount", SubjectNamespace: "ns", SubjectName: "reader", Rules: []model.RBACRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}, RoleKind: "ClusterRole", RoleName: "view"},
		}}
		fs := run(t, ClusterAdminSA, &rules.Input{Inventory: inv})
		if len(fs) != 1 || fs[0].Resource != "k8s:prod/kube-system/ServiceAccount/scanner" {
			t.Errorf("one finding per cluster-wide admin service account: %+v", fs)
		}
	})
	t.Run("aws-admin", func(t *testing.T) {
		b := graph.NewBuilder()
		pod := model.NewID(model.KindK8sWorkload, "k8s:prod/ns/Deployment/api")
		role := model.NewID(model.KindIAMRole, "arn:aws:iam::111122223333:role/admin")
		lone := model.NewID(model.KindIAMRole, "arn:aws:iam::111122223333:role/break-glass")
		p := b.Node(pod, model.KindK8sWorkload, "k8s:prod/ns/Deployment/api")
		r := b.Node(role, model.KindIAMRole, "arn:aws:iam::111122223333:role/admin")
		b.Node(lone, model.KindIAMRole, "arn:aws:iam::111122223333:role/break-glass")
		b.SetAdmin(role, "arn:aws:iam::111122223333:role/admin")
		b.SetAdmin(lone, "arn:aws:iam::111122223333:role/break-glass")
		b.Edge(&graph.Edge{From: p, To: r, Kind: graph.RunsAs, Sub: "irsa", For: graph.NoNode, Verdict: eval.Allow, Confidence: graph.High})
		g := b.Build()
		entry, _ := g.Lookup(pod) // Build sorts the nodes: look the entry up again
		in := &rules.Input{Inventory: &model.Inventory{}, Graph: g, Entries: map[graph.NodeID]rules.Entry{entry: {}}}
		fs := run(t, ReachableAWSAdmin, in)
		if len(fs) != 1 || fs[0].Resource != "arn:aws:iam::111122223333:role/admin" || fs[0].Where == nil || len(fs[0].Where.Reach) != 1 {
			t.Errorf("only the administrator an entry reaches: %+v", fs)
		}
	})
}
