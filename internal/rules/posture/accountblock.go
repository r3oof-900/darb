package posture

import (
	"strings"

	"github.com/r3oof-900/darb/internal/access"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// AccountPublicAccessOff is the rule ID of an account whose S3 Block Public
// Access is entirely off (item 12).
const AccountPublicAccessOff = "DARB-POST-010"

func accountBlockRule() rules.Rule {
	return &rule{
		meta(AccountPublicAccessOff, "Account S3 Block Public Access is off",
			"With all four account settings off (or none configured), only each bucket's own settings stand between a public policy or ACL and the internet, and anyone who can change a bucket's settings can make it public. High when a bucket of the account has a public policy that RestrictPublicBuckets does not stop, or a public ACL (AllUsers, AuthenticatedUsers) with ACLs enabled that IgnorePublicAcls does not ignore. Unknown, and not reported, when the settings could not be read.",
			scoring.BaseMedium, []string{"T1530"},
			[]rules.Reference{ref("Amazon S3 › Blocking public access", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html")},
			[]string{"37_public_access/vulnerable", "37_public_access/restricted"}, []string{"37_public_access/account_restricts", "12_public_bucket/account_block"}),
		graph.High, accountBlockOff,
	}
}

// accountBlockOff: one finding per account whose four settings are known
// off, named by the account root (DESIGN.md 8.1).
func accountBlockOff(in *rules.Input) []hit {
	inv := in.Inventory
	var out []hit
	for _, a := range inv.AccountBlocks {
		if !a.Off() {
			continue
		}
		h := hit{location: a.Source, where: accountBlockWhere(a), evidence: []string{"account " + a.Account + ": block_public_acls, ignore_public_acls, block_public_policy, restrict_public_buckets all false at " + a.Source.String()}}
		partition := "aws"
		for _, r := range inv.Resources {
			if r.Kind() != model.KindS3Bucket || r.Account() != a.Account {
				continue
			}
			partition, _, _ = strings.Cut(strings.TrimPrefix(r.ARN(), "arn:"), ":")
			if why := exposed(inv, r); why != "" {
				h.base = scoring.BaseHigh
				h.evidence = append(h.evidence, "bucket "+r.ARN()+": "+why)
			}
		}
		h.resource = "arn:" + partition + ":iam::" + a.Account + ":root"
		h.id = model.NewID(model.KindAccountRoot, h.resource)
		out = append(out, h)
	}
	return out
}

// exposed says why a bucket is public in effect ("" when it is not): a
// public policy RestrictPublicBuckets does not stop, or a public ACL with
// ACLs enabled that IgnorePublicAcls does not ignore. An unknown counts
// (the worst case).
func exposed(inv *model.Inventory, r *model.Resource) string {
	public := model.False
	for _, ap := range inv.Policies {
		if ap.Target == r.ID() && ap.Doc.Kind() == model.PolicyResource {
			public = public.Or(access.PublicPolicy(ap.Doc))
		}
	}
	var why []string
	if public != model.False && public.And(inv.RestrictPublic(r)) != model.True {
		why = append(why, "public bucket policy ("+public.String()+"), restrict_public_buckets "+inv.RestrictPublic(r).String())
	}
	s := r.S3()
	if len(s.PublicACL) > 0 && s.ACLs != model.False && inv.IgnorePublic(r) != model.True {
		why = append(why, "public bucket ACL "+strings.Join(s.PublicACL, ", ")+", ignore_public_acls "+inv.IgnorePublic(r).String())
	}
	return strings.Join(why, "; ")
}
