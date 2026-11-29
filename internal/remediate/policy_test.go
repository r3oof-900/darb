package remediate

import (
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

func doc(t *testing.T, id string, kind model.PolicyKind) *model.PolicyDocument {
	t.Helper()
	st := &model.StatementInput{Effect: model.EffectAllow, Action: []string{"s3:GetObject"}, Resource: []string{"*"}}
	if kind == model.PolicyResource {
		st.Principal = model.NewPrincipalSpec(false, []model.PrincipalRef{{Type: model.PrincipalAWS, Value: "arn:aws:iam::111122223333:role/app"}})
	}
	d, err := model.NewPolicyDocument(&model.PolicyInput{ID: id, Kind: kind, Statements: []*model.StatementInput{st}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Item 28: a resource side's Deny goes in the resource's own policy, a
// snapshot's ("<ARN>#bucket-policy", "<ARN>#key-policy") included; the
// identity side's test used to take those IDs for managed policies.
func TestDenyTargetResourcePolicies(t *testing.T) {
	const (
		bucketPolicy = "arn:aws:s3:::example-data#bucket-policy"
		keyPolicy    = "arn:aws:kms:us-east-1:111122223333:key/k1#key-policy"
		tfPolicy     = "aws_s3_bucket_policy.data"
		defaultKey   = "arn:aws:kms:us-east-1:111122223333:key/k2#key-policy"
		managed      = "arn:aws:iam::111122223333:policy/shared"
	)
	inv := &model.Inventory{Policies: []*model.AttachedPolicy{
		{Target: "bucket", Doc: doc(t, bucketPolicy, model.PolicyResource)},
		{Target: "key1", Doc: doc(t, keyPolicy, model.PolicyResource)},
		{Target: "bucket2", Doc: doc(t, tfPolicy, model.PolicyResource)},
		{Target: "key2", Doc: doc(t, defaultKey, model.PolicyResource), Default: "kms-default-key-policy"},
		{Target: "role-a", Doc: doc(t, managed, model.PolicyIdentity)},
		{Target: "role-b", Doc: doc(t, managed, model.PolicyIdentity)},
	}}
	for _, c := range []struct {
		side, policy, doc, reason string
	}{
		{graph.SideResource, bucketPolicy, bucketPolicy, ""},
		{graph.SideResource, keyPolicy, keyPolicy, ""},
		{graph.SideResource, tfPolicy, tfPolicy, ""},
		{graph.SideResource, defaultKey, "", "is a documented default"},
		{graph.SideIdentity, managed, "", "is a managed policy used by 2 principals"},
	} {
		x := &context{in: &Input{Inventory: inv}, fix: &graph.Fix{Side: c.side, Grants: []graph.Grant{{Policy: c.policy}}}}
		if c.reason != "" {
			// The managed-policy message names the principal: give it an edge.
			b := graph.NewBuilder()
			n := b.Node("p", model.KindIAMRole, "arn:aws:iam::111122223333:role/app")
			b.Edge(&graph.Edge{From: n, To: n, Kind: graph.CanRead, For: graph.NoNode})
			x.g = b.Build()
			x.e = x.g.Edge(0)
		}
		got, reason := x.denyTarget()
		if got != c.doc || !strings.Contains(reason, c.reason) {
			t.Errorf("%s side, %s: %q, %q; want %q, a reason containing %q", c.side, c.policy, got, reason, c.doc, c.reason)
		}
	}
}
