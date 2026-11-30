package graph

import (
	"fmt"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/model"
)

// Undecided says what would decide an UNKNOWN path: the context keys a
// condition needs (set them under assume: in darb.yaml), the values that
// are not known statically (scan a plan), the preconditions to state.
func (g *Graph) Undecided(path []EdgeID) []string {
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	var visit func(id EdgeID)
	visit = func(id EdgeID) {
		e := g.Edge(id)
		for _, u := range e.Under {
			visit(u)
		}
		if e.Precondition != nil && e.Precondition.State == model.Unknown {
			add("state whether " + e.Precondition.Reason + " (" + g.Describe(id) + ")")
		}
		if e.Verdict != eval.Unknown {
			return
		}
		for _, u := range e.Unresolved {
			add(missingOf(&u))
		}
		if len(e.Unresolved) == 0 && len(e.Under) == 0 {
			from, to := g.Node(e.From).Identity, g.Node(e.To).Identity
			if model.ContainsUnresolved(from) || model.ContainsUnresolved(to) {
				add("scan a Terraform plan (--plan): " + g.Describe(id) + " names a value that is not known statically")
			} else {
				add("decide " + g.Describe(id) + ": " + strings.Join(e.Evidence, "; "))
			}
		}
	}
	for _, id := range path {
		visit(id)
	}
	return out
}

// missingOf says what decides one undecided element: a context key to
// assume, or a value a plan would resolve.
func missingOf(u *Unknown) string {
	if u.Element == "Credentials" { // a user's key state: from the account, never Terraform (item 29)
		return fmt.Sprintf("%s of %s is not in the input (%s): %s", u.Key, u.Policy, u.Reason, model.CredentialReportStep)
	}
	if ids := model.UnresolvedIDs(u.Reason); len(ids) > 0 {
		if decide, ok := model.DarbUnknown(ids[0]); ok { // no input value: no plan resolves it (item 29)
			return strings.TrimSpace(u.Element+" "+u.Key) + " of " + u.Policy + ": " + decide
		}
		// The value, not the context, is unknown: a Terraform value that is
		// not known statically (SCORING.md 4.1, resolve steps).
		how := "scan a Terraform plan (--plan)"
		if name, ok := strings.CutPrefix(ids[0], "var."); ok {
			how = "set " + name + " with -var-file, or scan a Terraform plan (--plan)"
		}
		return fmt.Sprintf("%s %s of %s comes from %s, which is not known statically: %s", u.Element, u.Key, u.Policy, ids[0], how)
	}
	if u.Element == "Condition" && strings.Contains(u.Key, ":") && !model.ContainsUnresolved(u.Key) {
		return fmt.Sprintf("set `assume: {%q: [...]}` in darb.yaml: %s conditions on %s, whose value is not in the input (%s)",
			u.Key, u.Policy, u.Key, u.Reason)
	}
	if u.Element == "BucketKey" { // access.BucketKeyElement
		return fmt.Sprintf("the S3 Bucket Key setting of %s is not in the input, and it decides the KMS encryption context "+
			"(the bucket ARN with a Bucket Key, the object ARN without): state bucket_key_enabled in its "+
			"aws_s3_bucket_server_side_encryption_configuration, or scan a snapshot of its account (%s)", u.Policy, u.Reason)
	}
	if u.Element == "KMSGrant" { // access.KMSGrantElement
		return fmt.Sprintf("%s gives %s, of another account, the operation; the KMS documentation does not say whether "+
			"a grant needs an IAM allow in the grantee's account too: decide it, or revoke the grant (%s)", u.Policy, u.Key, u.Reason)
	}
	if key, ok := strings.CutSuffix(u.Policy, "#key-policy-not-in-input"); ok {
		return fmt.Sprintf("the KMS key %s is not in the input, so its key policy is unknown: "+
			"scan the key's Terraform or plan, or a snapshot of its account", key)
	}
	if name, ok := awsManagedPolicy(u.Policy); ok {
		return fmt.Sprintf("the AWS managed policy %s is not in the managed policy snapshot, so what it grants is unknown: "+
			"managed policy snapshot is incomplete: run tools/refresh-managed-policies", name)
	}
	// No input value is named (those are placeholders, above): a Terraform
	// plan would not decide it, so none is suggested (item 29).
	return fmt.Sprintf("decide %s %s of %s: %s", u.Element, u.Key, u.Policy, u.Reason)
}

// awsManagedPolicy returns the name of an AWS managed policy ARN
// (arn:<partition>:iam::aws:policy/<path><name>).
func awsManagedPolicy(policyARN string) (string, bool) {
	_, rest, ok := strings.Cut(policyARN, ":iam::aws:policy/")
	if !ok || !strings.HasPrefix(policyARN, "arn:") || rest == "" {
		return "", false
	}
	return rest[strings.LastIndex(rest, "/")+1:], true
}
