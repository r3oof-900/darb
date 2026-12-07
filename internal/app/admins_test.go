package app

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// Item 26: who is an administrator (SCORING.md 1.5). A real user whose
// policies allow "*" on "*" is one (AdministratorAccess alone), not with
// a Deny statement or a permissions boundary; a Kubernetes subject bound
// to cluster-admin is one, and so is a subject that escalated to it
// cluster-wide, not one that is an admin of one namespace.
func TestAdministrators(t *testing.T) {
	t.Parallel()
	const breakGlass = "arn:aws:iam::111122223333:user/break-glass"
	const anyPermission = "aws:iam:user:any-permission:" + breakGlass
	deny, err := model.NewPolicyDocument(&model.PolicyInput{ID: "deny-delete", Kind: model.PolicyIdentity, Statements: []*model.StatementInput{{
		Effect: model.EffectDeny, Action: []string{"s3:DeleteBucket"}, Resource: []string{"*"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, fixture string
		change        func(inv *model.Inventory, id model.ID)
		admins        []string // the admins, as kind:identity, among those the test looks for
	}{
		// break-glass may rewrite its own policies: its "any permission"
		// node is an administrator too.
		{"AdministratorAccess alone", "29_credential_leak/admin_user", nil, []string{anyPermission, "aws:iam:user:" + breakGlass}},
		// The Deny limits the user, not what it can make of itself: it may
		// still rewrite its policies, and that node has no Deny.
		{"with a Deny", "29_credential_leak/admin_user", func(inv *model.Inventory, id model.ID) {
			inv.Policies = append(slices.Clone(inv.Policies), &model.AttachedPolicy{Target: id, Doc: deny})
		}, []string{anyPermission}},
		// A boundary limits both.
		{"with a boundary", "29_credential_leak/admin_user", func(inv *model.Inventory, id model.ID) {
			inv.Boundaries = append(slices.Clone(inv.Boundaries), &model.AttachedPolicy{Target: id, Doc: deny})
		}, nil},
		{"cluster-admin binding", "30_sa_token_secret/vulnerable", nil, []string{"k8s:serviceaccount:k8s:arn:aws:eks:us-east-1:111122223333:cluster/prod/kube-system/ServiceAccount/scanner"}},
		{"escalated cluster-wide", "31_rbac_bind_escalate/vulnerable", nil, []string{"k8s:subject:rbac-escalated:k8s:arn:aws:eks:us-east-1:111122223333:cluster/prod/ci/ServiceAccount/runner"}},
		{"admin of one namespace", "31_rbac_bind_escalate/namespace_bind", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := scansFor(t, copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", filepath.FromSlash(tc.fixture))))["normalized.golden.json"]
			l, err := Load(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				inv := *l.Inventory
				tc.change(&inv, model.NewID(model.KindIAMUser, breakGlass))
				l.Inventory = &inv
			}
			a, err := Analyze(l, in.Config, DefaultFailOn)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			g := a.AccessGraph
			for i := range g.NumNodes() {
				n := g.Node(graph.NodeID(i))
				if n.Admin != "" && (n.Identity == breakGlass || strings.Contains(n.Identity, "/scanner") || strings.Contains(n.Identity, "/runner")) {
					got = append(got, string(n.Kind)+":"+n.Identity)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.admins) {
				t.Fatalf("admins %v, want %v", got, tc.admins)
			}
		})
	}
}

// Item 26: a floored finding says why, and an explicit classification
// stays (the floor is about the identity taken over, not the data).
func TestAdminFloorEvidence(t *testing.T) {
	t.Parallel()
	const scanner = "k8s:arn:aws:eks:us-east-1:111122223333:cluster/prod/kube-system/ServiceAccount/scanner"
	for _, tc := range []struct{ fixture, jewel, want string }{
		{
			"30_sa_token_secret/explicit_internal", "k8s:arn:aws:eks:us-east-1:111122223333:cluster/prod/kube-system/Secret/scanner-admin-token",
			"severity floor: this path takes over " + scanner + "; the explicit classification internal was kept",
		},
		{"30_sa_token_secret/vulnerable", "arn:aws:s3:::acme-customer-pii", "severity floor: this path takes over " + scanner},
		{
			"22_direct_and_escalation/vulnerable", "arn:aws:s3:::acme-customer-pii",
			"severity floor: this path takes over arn:aws:iam::111122223333:role/ops",
		},
	} {
		in := scansFor(t, copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", filepath.FromSlash(tc.fixture))))["normalized.golden.json"]
		l, err := Load(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		a, err := Analyze(l, in.Config, DefaultFailOn)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for i := range a.Findings {
			f := &a.Findings[i]
			if f.Jewel == tc.jewel && f.Factors.Score == 450 {
				found = found || slices.Contains(f.Evidence, tc.want)
				if f.JewelClassification == "internal" && f.Factors.Impact != 440 {
					t.Errorf("%s: the floor changes no factor: impact %d", tc.fixture, f.Factors.Impact)
				}
			}
		}
		if !found {
			t.Errorf("%s: no floored finding says %q", tc.fixture, tc.want)
		}
	}
}
