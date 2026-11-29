package access

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/scoring"
)

// k8sSecretReads adds CAN_READ_PLAINTEXT[k8s] to a Kubernetes Secret from
// every subject whose RBAC may get, list or watch it (list and watch
// return the data too; Kubernetes, "Good practices for Kubernetes
// Secrets"). The API returns the value decoded, so there is no decrypt
// step. The edge needs the subject's Kubernetes credentials: the path
// search allows it only after the token or a mapping, never with the
// cloud identity alone (paths.allowed). Its one side is the RBAC rule.
func (b *builder) k8sSecretReads(j *model.Resource) {
	cluster, ns, name, ok := splitSecretIdentity(j.ARN())
	if !ok {
		return
	}
	for _, g := range b.rbacGrants() {
		if g.Cluster != cluster || g.Namespace != "" && g.Namespace != ns {
			continue
		}
		verdict := eval.Allow
		switch {
		case g.Unresolved != "":
			verdict = eval.Unknown // the role is not in the input
		case !readsSecret(g.Rules, name):
			continue
		}
		for _, from := range b.grantSubjects(g) {
			b.edge(from, j.ID(), graph.CanReadPlaintext, "k8s", &eval.Decision{Verdict: verdict}, func(e *graph.Edge) {
				e.Evidence = []string{"RBAC " + g.Source.String()}
				e.Fixes = []graph.Fix{{
					Side: graph.SideRBAC, Kind: graph.FixRevoke, Policy: "RBAC " + g.Source.String(),
					Cost: scoring.FixCost(graph.CanReadPlaintext, "k8s", graph.SideRBAC, graph.FixRevoke),
				}}
				inferredToken(j, e)
			})
		}
	}
	b.mounts(j, cluster, ns, name)
	b.tokenHolder(j, cluster, ns)
}

// grantSubjects: the nodes an RBAC grant applies to: its subject, and,
// for a group every service account of a namespace is in
// (system:serviceaccounts[:<ns>], system:authenticated), those accounts.
func (b *builder) grantSubjects(g *model.RBACGrant) []model.ID {
	var out []model.ID
	if from, known := b.rbacSubject(g); known {
		out = append(out, from)
	}
	if g.SubjectKind == "Group" {
		for _, sa := range b.inv.ServiceAccounts {
			if model.GrantCovers(g, sa.Cluster, sa.Namespace, sa.Name) {
				out = append(out, sa.ID)
			}
		}
	}
	return out
}

// tokenHolder: whoever reads a service account's legacy token Secret acts
// as that account in the Kubernetes API (CAN_ESCALATE[sa-token], item 15):
// RBAC only, no cloud identity (a legacy token's issuer and audience are
// the API server's, which STS does not accept as an IRSA web identity).
// Its fix: delete the legacy Secret and use projected tokens (workload,
// revoke, 5; manual, the command shown, never run).
func (b *builder) tokenHolder(j *model.Resource, cluster, ns string) {
	t, ok := j.Token()
	if !ok {
		return
	}
	sa := saID(cluster, ns, t.Account)
	if _, known := b.g.Lookup(sa); !known {
		return
	}
	_, _, name, _ := splitSecretIdentity(j.ARN())
	b.edge(j.ID(), sa, graph.CanEscalate, "sa-token", &eval.Decision{Verdict: eval.Allow}, func(e *graph.Edge) {
		e.Evidence = []string{"Secret " + ns + "/" + name + " holds the legacy token of " + ns + "/" + t.Account}
		e.Fixes = []graph.Fix{{
			Side: graph.SideWorkload, Kind: graph.FixRevoke, Cost: tokenSecretCost,
			Policy: "Secret " + ns + "/" + name + ": delete the legacy token (kubectl delete secret " + name + " -n " + ns +
				"; use projected service account tokens)",
		}}
		inferredToken(j, e)
	})
}

// tokenSecretCost: deleting a legacy token Secret may break a client that
// still uses it: a revoke at the price of the other Kubernetes revokes.
const tokenSecretCost = 5

// inferredToken: an edge into or out of a Secret known as a token only by
// its annotation has medium confidence (the severity is the worst case).
func inferredToken(j *model.Resource, e *graph.Edge) {
	if t, ok := j.Token(); ok && !t.ByType && e.Confidence == graph.High {
		e.Confidence = graph.Medium
	}
}

// mounts adds the reads of a Secret that need no RBAC read of it (DESIGN.md
// 7.2): CAN_READ_PLAINTEXT[mount] from each workload of its namespace whose
// pod spec names it (the kubelet gives it to the pod), and
// CAN_READ_PLAINTEXT[pod-create] from each subject that may create pods in
// its namespace (a pod it creates may name any Secret of the namespace).
// A grant whose role is not in the input already gives an unknown [k8s]
// read; it adds no second unknown edge.
func (b *builder) mounts(j *model.Resource, cluster, ns, name string) {
	for _, w := range b.inv.Workloads {
		if w.Cluster() != cluster || w.Namespace() != ns || !slices.Contains(w.SecretRefs(), name) {
			continue
		}
		b.g.Node(w.ID(), model.KindK8sWorkload, w.Identity())
		spec := "pod spec " + w.Source().String()
		b.edge(w.ID(), j.ID(), graph.CanReadPlaintext, graph.SubMount, &eval.Decision{Verdict: eval.Allow}, func(e *graph.Edge) {
			e.Evidence = []string{spec + " names Secret " + name}
			e.Fixes = []graph.Fix{{
				Side: graph.SideWorkload, Kind: graph.FixRevoke, Policy: spec,
				Cost: scoring.FixCost(graph.CanReadPlaintext, graph.SubMount, graph.SideWorkload, graph.FixRevoke),
			}}
		})
	}
	for _, g := range b.rbacGrants() {
		if g.Cluster != cluster || g.Namespace != "" && g.Namespace != ns || g.Unresolved != "" || !createsPods(g.Rules) {
			continue
		}
		for _, from := range b.grantSubjects(g) {
			b.edge(from, j.ID(), graph.CanReadPlaintext, graph.SubPodCreate, &eval.Decision{Verdict: eval.Allow}, func(e *graph.Edge) {
				e.Evidence = []string{"RBAC " + g.Source.String() + " may create pods in " + ns}
				e.Fixes = []graph.Fix{{
					Side: graph.SideRBAC, Kind: graph.FixRevoke, Policy: "RBAC " + g.Source.String(),
					Cost: scoring.FixCost(graph.CanReadPlaintext, graph.SubPodCreate, graph.SideRBAC, graph.FixRevoke),
				}}
				inferredToken(j, e)
			})
		}
	}
}

// createsPods: create on pods (core API group, every name), wildcards
// included. pods/exec is not counted: it runs in an existing pod, whose
// Secrets are those its spec names.
func createsPods(rules []model.RBACRule) bool {
	has := func(list []string, v string) bool { return slices.Contains(list, v) || slices.Contains(list, "*") }
	for _, r := range rules {
		if has(r.APIGroups, "") && len(r.ResourceNames) == 0 && has(r.Resources, "pods") && has(r.Verbs, "create") {
			return true
		}
	}
	return false
}

// rbacSubject is the node of a grant's subject: a service account in the
// input, a Kubernetes user or group, or an IAM principal (EKS access policy).
func (b *builder) rbacSubject(g *model.RBACGrant) (model.ID, bool) {
	if id, ok := b.escalated[g]; ok {
		return id, true // a grant an RBAC bind or escalate gives (item 22)
	}
	switch g.SubjectKind {
	case "ServiceAccount":
		id := saID(g.Cluster, g.SubjectNamespace, g.SubjectName)
		_, ok := b.g.Lookup(id)
		return id, ok
	case "User", "Group":
		return b.k8sSubject(g.Cluster, g.SubjectKind, g.SubjectName), true
	case model.SubjectIAMPrincipal:
		if p := b.principalFor(g.SubjectName); p != nil {
			return p.ID(), true
		}
	}
	return "", false
}

// readsSecret: get, list or watch on secrets (core API group), for every
// name or for this one.
func readsSecret(rules []model.RBACRule, name string) bool {
	has := func(list []string, v string) bool { return slices.Contains(list, v) || slices.Contains(list, "*") }
	for _, r := range rules {
		if !has(r.APIGroups, "") || !has(r.Resources, "secrets") {
			continue
		}
		if len(r.ResourceNames) > 0 && !slices.Contains(r.ResourceNames, name) {
			continue
		}
		if has(r.Verbs, "get") || has(r.Verbs, "list") || has(r.Verbs, "watch") {
			return true
		}
	}
	return false
}

// splitSecretIdentity splits "k8s:{cluster key}/{namespace}/Secret/{name}";
// the cluster key may be an ARN ("...:cluster/prod").
func splitSecretIdentity(id string) (cluster, ns, name string, ok bool) {
	s, found := strings.CutPrefix(id, "k8s:")
	i := strings.LastIndex(s, "/Secret/")
	if !found || i < 0 {
		return "", "", "", false
	}
	head, name := s[:i], s[i+len("/Secret/"):]
	j := strings.LastIndex(head, "/")
	if j < 0 {
		return "", "", "", false
	}
	return head[:j], head[j+1:], name, true
}
