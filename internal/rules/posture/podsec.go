package posture

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// Rule IDs of catalog 2.5.0, container isolation and Kubernetes RBAC (NIST
// SP 800-190 §3.3 and §3.4).
const (
	HostNamespaces    = "DARB-POST-023"
	HostPathMount     = "DARB-POST-024"
	DangerousCaps     = "DARB-POST-025"
	NotRestricted     = "DARB-POST-026"
	ReadsAllSecrets   = "DARB-POST-027" //nolint:gosec // G101: a rule ID, not a credential.
	AnonymousRBAC     = "DARB-POST-028"
	podSecurityStdURL = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
)

func podSecurityRules() []rules.Rule {
	pss := ref("Kubernetes › Pod Security Standards", podSecurityStdURL)
	return []rules.Rule{
		&rule{
			meta(HostNamespaces, "Workload shares the node's process or IPC namespace",
				"With hostPID the pod sees every process on the node and, with ptrace, reads their memory and environment (the credentials of other pods); with hostIPC it reads the node's shared memory. Pod Security Standards Baseline forbids both.",
				scoring.BaseHigh, []string{"T1611"}, []rules.Reference{pss},
				[]string{"41_pod_security/vulnerable"}, []string{"41_pod_security/fixed"}),
			graph.High, hostNamespaces,
		},
		&rule{
			meta(HostPathMount, "Workload mounts a path of the node",
				"A hostPath volume puts a directory of the node inside the pod. A mount of the node's root, its configuration, the container runtime's socket or the kubelet's directory is a way out of the container to the node and every pod on it: critical. Any other hostPath is high: Pod Security Standards Baseline forbids every one.",
				scoring.BaseHigh, []string{"T1611"}, []rules.Reference{pss, ref("Kubernetes › Volumes › hostPath", "https://kubernetes.io/docs/concepts/storage/volumes/#hostpath")},
				[]string{"41_pod_security/vulnerable"}, []string{"41_pod_security/fixed"}),
			graph.High, hostPaths,
		},
		&rule{
			meta(DangerousCaps, "Container adds a dangerous Linux capability",
				"securityContext.capabilities.add grants a capability that lets the container leave its isolation: SYS_ADMIN (mount, namespaces), SYS_MODULE (kernel modules), SYS_PTRACE (other processes), SYS_RAWIO, DAC_READ_SEARCH (any file), NET_ADMIN (the node's network), BPF, or ALL. Pod Security Standards Baseline allows none of them.",
				scoring.BaseHigh, []string{"T1611"}, []rules.Reference{pss},
				[]string{"41_pod_security/vulnerable"}, []string{"41_pod_security/fixed"}),
			graph.High, dangerousCaps,
		},
		&rule{
			meta(NotRestricted, "Container does not meet the Restricted Pod Security Standard",
				"The container leaves a Restricted control unset or off: allowPrivilegeEscalation false, runAsNonRoot true, capabilities drop ALL, and a seccompProfile of RuntimeDefault or Localhost. Each one makes a container compromise harder to turn into a node compromise. Low: a hardening gap, not a path by itself; the evidence lists the controls.",
				scoring.BaseLow, []string{"T1611"}, []rules.Reference{pss},
				[]string{"41_pod_security/vulnerable"}, []string{"41_pod_security/fixed"}),
			graph.High, notRestricted,
		},
		&rule{
			meta(ReadsAllSecrets, "Service account can read every Secret of a namespace or the cluster",
				"An RBAC grant gives a service account get, list or watch on secrets with no resourceNames: it reads every Secret in scope, today's and tomorrow's (database passwords, API keys, other accounts' tokens). list and watch return the values too. Cluster-admin grants are left to DARB-POST-012.",
				scoring.BaseHigh, []string{"T1552.007"},
				[]rules.Reference{ref("Kubernetes › RBAC good practices › Listing secrets", "https://kubernetes.io/docs/concepts/security/rbac-good-practices/#listing-secrets")},
				[]string{"41_pod_security/vulnerable"}, []string{"41_pod_security/fixed"}),
			graph.High, readsAllSecrets,
		},
		&rule{
			meta(AnonymousRBAC, "RBAC grants permissions to unauthenticated requests",
				"A binding names system:anonymous or system:unauthenticated: anyone who reaches the API server, with no credential at all, gets the role's permissions.",
				scoring.BaseCritical, []string{"T1190", "T1078.001"},
				[]rules.Reference{ref("Kubernetes › Authenticating › Anonymous requests", "https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests")},
				[]string{"41_pod_security/vulnerable"}, []string{"41_pod_security/fixed"}),
			graph.High, anonymousRBAC,
		},
	}
}

func workloadSetting(w *model.Workload, name, value, want, container string) rules.WhereSetting {
	kind, wname := workloadKindName(w)
	return rules.WhereSetting{Name: name, Value: value, Want: want, Container: container, Block: *w.Source(), Read: kubectlRead(w.Source(), kind, w.Namespace(), wname)}
}

func hostNamespaces(in *rules.Input) []hit {
	var out []hit
	for _, w := range in.Inventory.Workloads {
		s := w.Security()
		h := hit{resource: w.Identity(), id: w.ID(), location: *w.Source(), where: &rules.Where{Resource: w.Identity()}}
		for _, ns := range []struct {
			name string
			on   bool
		}{{"hostPID", s.HostPID}, {"hostIPC", s.HostIPC}} {
			if ns.on {
				h.evidence = append(h.evidence, ns.name+": true at "+w.Source().String())
				h.where.Settings = append(h.where.Settings, workloadSetting(w, ns.name, "true", "false", ""))
			}
		}
		if len(h.evidence) > 0 {
			out = append(out, h)
		}
	}
	return out
}

func hostPaths(in *rules.Input) []hit {
	var out []hit
	for _, w := range in.Inventory.Workloads {
		hp := w.Security().HostPaths
		if len(hp) == 0 {
			continue
		}
		h := hit{resource: w.Identity(), id: w.ID(), location: *w.Source(), where: &rules.Where{Resource: w.Identity()}}
		for _, v := range hp {
			vol, path, _ := strings.Cut(v, "=")
			if model.SensitiveHostPath(path) {
				h.base = scoring.BaseCritical
			}
			h.evidence = append(h.evidence, "volume "+vol+" mounts hostPath "+path)
			h.where.Settings = append(h.where.Settings, workloadSetting(w, "volume "+vol+" hostPath", path, "an emptyDir, a ConfigMap, a Secret or a PersistentVolumeClaim", ""))
		}
		out = append(out, h)
	}
	return out
}

func dangerousCaps(in *rules.Input) []hit {
	var out []hit
	for _, w := range in.Inventory.Workloads {
		h := hit{resource: w.Identity(), id: w.ID(), location: *w.Source(), where: &rules.Where{Resource: w.Identity()}}
		for _, c := range w.Security().Capabilities {
			container, cp, _ := strings.Cut(c, ":")
			if !slices.Contains(model.DangerousCapabilities(), cp) {
				continue
			}
			h.evidence = append(h.evidence, "container "+container+" adds "+cp)
			h.where.Settings = append(h.where.Settings, workloadSetting(w, "securityContext.capabilities.add", cp, "not added (drop ALL)", container))
		}
		if len(h.evidence) > 0 {
			out = append(out, h)
		}
	}
	return out
}

func notRestricted(in *rules.Input) []hit {
	var out []hit
	for _, w := range in.Inventory.Workloads {
		miss := w.Security().Unrestricted
		if len(miss) == 0 {
			continue
		}
		h := hit{resource: w.Identity(), id: w.ID(), location: *w.Source(), where: &rules.Where{Resource: w.Identity()}}
		for _, m := range miss {
			container, what, _ := strings.Cut(m, ": ")
			h.evidence = append(h.evidence, "container "+container+": "+what)
			h.where.Settings = append(h.where.Settings, workloadSetting(w, "securityContext", what, "the Restricted value", container))
		}
		out = append(out, h)
	}
	return out
}

// readsSecrets: get, list or watch on secrets of the core group with no
// resourceNames (wildcards count).
func readsSecrets(rs []model.RBACRule) []string {
	var verbs []string
	for _, r := range rs {
		if len(r.ResourceNames) > 0 || !anyOf(r.APIGroups, "") || !anyOf(r.Resources, "secrets") {
			continue
		}
		for _, v := range []string{"get", "list", "watch"} {
			if anyOf(r.Verbs, v) && !slices.Contains(verbs, v) {
				verbs = append(verbs, v)
			}
		}
	}
	return verbs
}

func anyOf(list []string, v string) bool {
	return slices.Contains(list, v) || slices.Contains(list, "*")
}

func readsAllSecrets(in *rules.Input) []hit {
	var out []hit
	idx := map[string]int{}
	for _, g := range in.Inventory.RBAC {
		if g.Unresolved != "" || g.SubjectKind != "ServiceAccount" || g.Namespace == "" && model.ClusterAdmin(g.Rules) {
			continue
		}
		verbs := readsSecrets(g.Rules)
		if len(verbs) == 0 {
			continue
		}
		id := model.K8sIdentity(g.Cluster, g.SubjectNamespace, "ServiceAccount", g.SubjectName)
		scope := "namespace " + g.Namespace
		if g.Namespace == "" {
			scope = "the whole cluster"
		}
		role := g.RoleKind + "/" + g.RoleName
		ev := strings.Join(verbs, ", ") + " on every Secret of " + scope + " through " + role + " at " + g.Source.String()
		grant := rules.WhereGrant{RoleKind: g.RoleKind, RoleName: g.RoleName, Location: g.Source}
		if i, ok := idx[id]; ok {
			out[i].evidence = append(out[i].evidence, ev)
			out[i].where.RBAC = append(out[i].where.RBAC, grant)
			continue
		}
		idx[id] = len(out)
		out = append(out, hit{
			resource: id, id: model.NewID(model.KindK8sServiceAcct, id), location: g.Source, evidence: []string{ev},
			where: &rules.Where{Resource: id, RBAC: []rules.WhereGrant{grant}},
		})
	}
	return out
}

func anonymousRBAC(in *rules.Input) []hit {
	var out []hit
	idx := map[string]int{}
	for _, g := range in.Inventory.RBAC {
		if len(g.Rules) == 0 && g.Unresolved == "" {
			continue
		}
		var kind model.NodeKind
		switch {
		case g.SubjectKind == "User" && g.SubjectName == "system:anonymous":
			kind = model.KindK8sUser
		case g.SubjectKind == "Group" && g.SubjectName == "system:unauthenticated":
			kind = model.KindK8sGroup
		default:
			continue
		}
		id := model.K8sIdentity(g.Cluster, "", g.SubjectKind, g.SubjectName)
		scope := "namespace " + g.Namespace
		if g.Namespace == "" {
			scope = "the whole cluster"
		}
		ev := "bound to " + g.RoleKind + "/" + g.RoleName + " in " + scope + " at " + g.Source.String()
		grant := rules.WhereGrant{RoleKind: g.RoleKind, RoleName: g.RoleName, Location: g.Source}
		if i, ok := idx[id]; ok {
			out[i].evidence = append(out[i].evidence, ev)
			out[i].where.RBAC = append(out[i].where.RBAC, grant)
			continue
		}
		idx[id] = len(out)
		out = append(out, hit{
			resource: id, id: model.NewID(kind, id), location: g.Source, evidence: []string{ev},
			where: &rules.Where{Resource: id, RBAC: []rules.WhereGrant{grant}},
		})
	}
	return out
}
