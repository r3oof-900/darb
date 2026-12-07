package app

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// Item 12: RestrictPublicBuckets on a bucket with a public policy keeps it
// from "only AWS service principals and authorized users within the bucket
// owner's account": every other account loses the policy's grant, the
// owner's own roles keep it (S3 User Guide › Blocking public access).
func TestRestrictPublicBucketsBlocksOtherAccounts(t *testing.T) {
	t.Parallel()
	const bucket = "arn:aws:s3:::acme-marketing-leads"
	const other = "arn:aws:iam::444455556666:role/partner-reader"
	const own = "arn:aws:iam::111122223333:role/marketing-reader"
	for _, tc := range []struct {
		variant string
		want    []string // the injected roles that read the bucket
	}{
		{"account_block", []string{own}},     // the account's RestrictPublicBuckets is on
		{"vulnerable", []string{own, other}}, // all off: the public policy grants every account (sorted)
	} {
		t.Run(tc.variant, func(t *testing.T) {
			in := scansFor(t, copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", "12_public_bucket", tc.variant)))["normalized.golden.json"]
			l, err := Load(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			read, err := model.NewPolicyDocument(&model.PolicyInput{ID: "reader", Kind: model.PolicyIdentity, Statements: []*model.StatementInput{{
				Effect: model.EffectAllow, Action: []string{"s3:GetObject"}, Resource: []string{bucket + "/*"},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			inv := *l.Inventory
			inv.Principals, inv.Policies = slices.Clone(inv.Principals), slices.Clone(inv.Policies)
			for _, r := range []string{other, own} {
				account := r[13:25]
				p := model.NewPrincipal(model.KindIAMRole, r, account, &model.SourceLocation{})
				inv.Principals = append(inv.Principals, p)
				inv.Policies = append(inv.Policies, &model.AttachedPolicy{Target: p.ID(), Doc: read})
			}
			l.Inventory = &inv
			a, err := Analyze(l, in.Config, DefaultFailOn)
			if err != nil {
				t.Fatal(err)
			}
			g := a.AccessGraph
			var got []string
			for i := 0; i < g.NumEdges(); i++ {
				e := g.Edge(graph.EdgeID(i))
				if from := g.Node(e.From).Identity; e.Kind == graph.CanRead && g.Node(e.To).Identity == bucket && (from == other || from == own) {
					got = append(got, from)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("readers %v, want %v", got, tc.want)
			}
		})
	}
}
