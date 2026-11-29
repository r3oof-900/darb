package model

import "testing"

func TestRBACPrivilege(t *testing.T) {
	cases := []struct {
		name            string
		rules           []RBACRule
		controls, admin bool
	}{
		{"create pods", []RBACRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}}}, true, false},
		{"exec", []RBACRule{{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}}}, true, false},
		{"token", []RBACRule{{APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}, Verbs: []string{"create"}}}, true, false},
		{"impersonate", []RBACRule{{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{"impersonate"}}}, true, false},
		{"cluster-admin", []RBACRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}, true, true},
		{"named pods", []RBACRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}, ResourceNames: []string{"p"}}}, false, false},
		{"another group", []RBACRule{{APIGroups: []string{"apps"}, Resources: []string{"*"}, Verbs: []string{"*"}}}, false, false},
		{"read only", []RBACRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}, false, false},
		{"named admin", []RBACRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}, ResourceNames: []string{"x"}}}, false, false},
	}
	for _, c := range cases {
		if got := ControlsServiceAccounts(c.rules); got != c.controls {
			t.Errorf("%s: ControlsServiceAccounts %v", c.name, got)
		}
		if got := ClusterAdmin(c.rules); got != c.admin {
			t.Errorf("%s: ClusterAdmin %v", c.name, got)
		}
	}
}

func TestGrantCovers(t *testing.T) {
	sa := &RBACGrant{Cluster: "c", SubjectKind: "ServiceAccount", SubjectNamespace: "ns", SubjectName: "a"}
	all := &RBACGrant{Cluster: "c", SubjectKind: "Group", SubjectName: GroupServiceAccounts}
	auth := &RBACGrant{Cluster: "c", SubjectKind: "Group", SubjectName: GroupAuthenticated}
	ns := &RBACGrant{Cluster: "c", SubjectKind: "Group", SubjectName: "system:serviceaccounts:ns"}
	other := &RBACGrant{Cluster: "c", SubjectKind: "Group", SubjectName: "system:serviceaccounts:other"}
	user := &RBACGrant{Cluster: "c", SubjectKind: "User", SubjectName: "alice"}
	for _, c := range []struct {
		g    *RBACGrant
		want bool
	}{{sa, true}, {all, true}, {auth, true}, {ns, true}, {other, false}, {user, false}} {
		if got := GrantCovers(c.g, "c", "ns", "a"); got != c.want {
			t.Errorf("%s %s: %v", c.g.SubjectKind, c.g.SubjectName, got)
		}
	}
	if GrantCovers(sa, "other-cluster", "ns", "a") || GrantCovers(sa, "c", "ns", "b") || ServiceAccountInGroup("devs", "ns") {
		t.Error("another cluster, account or group")
	}
	r := NewResource(&ResourceInput{Kind: KindK8sSecret, ARN: "k8s:c/ns/Secret/t", Token: ServiceAccountToken{Account: "a", ByType: true}})
	if tok, ok := r.Token(); !ok || tok.Account != "a" || !tok.ByType {
		t.Errorf("token: %+v", tok)
	}
	if _, ok := NewResource(&ResourceInput{Kind: KindK8sSecret, ARN: "k8s:c/ns/Secret/o"}).Token(); ok {
		t.Error("an ordinary Secret holds no token")
	}
}
