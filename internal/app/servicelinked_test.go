package app

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// Item 33: no IAM change reaches a service-linked role (IAM refuses them:
// UnmodifiableEntity), so an administrator gets no modify-policy,
// update-trust or boundary edge into one, while an ordinary role beside it
// still gets them.
func TestNoEscalationIntoServiceLinkedRoles(t *testing.T) {
	t.Parallel()
	// 34/vulnerable: three real administrators (Allow "*" on "*").
	in := scansFor(t, copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", "34_shortest_paths", "vulnerable")))["normalized.golden.json"]
	l, err := Load(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	const slr = "arn:aws:iam::111122223333:role/aws-service-role/elasticloadbalancing.amazonaws.com/AWSServiceRoleForElasticLoadBalancing"
	const plain = "arn:aws:iam::111122223333:role/ordinary"
	trust, err := model.NewPolicyDocument(&model.PolicyInput{ID: "slr-trust", Kind: model.PolicyResource, Statements: []*model.StatementInput{{
		Effect: model.EffectAllow, Action: []string{"sts:AssumeRole"},
		Principal: model.NewPrincipalSpec(false, []model.PrincipalRef{{Type: model.PrincipalService, Value: "elasticloadbalancing.amazonaws.com"}}),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	inv := *l.Inventory
	for _, r := range []string{slr, plain} {
		p := model.NewPrincipal(model.KindIAMRole, r, "111122223333", &model.SourceLocation{})
		inv.Principals = append(slices.Clone(inv.Principals), p)
		inv.Trusts = append(slices.Clone(inv.Trusts), model.NewTrustRelationship(p.ID(), trust))
	}
	l.Inventory = &inv
	a, err := Analyze(l, in.Config, DefaultFailOn)
	if err != nil {
		t.Fatal(err)
	}
	g := a.AccessGraph
	into := map[string][]string{}
	for i := 0; i < g.NumEdges(); i++ {
		e := g.Edge(graph.EdgeID(i))
		if to := g.Node(e.To).Identity; e.Kind == graph.CanEscalate && (to == slr || to == plain) {
			into[to] = append(into[to], e.Sub)
		}
	}
	if len(into[slr]) > 0 {
		t.Fatalf("escalations into the service-linked role: %v", into[slr])
	}
	if !slices.ContainsFunc(into[plain], func(s string) bool { return strings.Contains(s, "update-trust") }) {
		t.Fatalf("the ordinary role beside it must still be reachable by update-trust (the admin can): %v", into[plain])
	}
}
