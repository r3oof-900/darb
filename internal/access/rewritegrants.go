package access

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/scoring"
)

// rewriteGrant: one resource policy a principal can rewrite in its own
// account to grant itself access (item 4, DESIGN.md §7.2): the grant it
// would write, and the fixes that stop the rewrite (each Put* request's
// sides: the identity grant, and the resource policy when it grants the
// Put*, as a key policy delegating to the account does).
type rewriteGrant struct {
	doc   *model.PolicyDocument
	fixes []graph.Fix
	// actions: the Put* actions that grant the rewrite (item 41).
	actions []string
	// decision: whether the Put* is granted: ALLOW, or UNKNOWN naming what
	// is undecided (UNKNOWN is never safe: the edge stays, and dominance
	// hides it where a direct path holds, DESIGN.md 8).
	decision eval.Decision
}

// rewriteResources: for each role and user that can rewrite, in its own
// account, a crown-jewel bucket's policy (s3:PutBucketPolicy), a secret's
// or a parameter's resource policy (secretsmanager:PutResourcePolicy,
// ssm:PutResourcePolicy; item 41), or the key policy of the key protecting
// one (kms:PutKeyPolicy, or kms:CreateGrant to itself), the synthetic
// principal "with those resource policies granting it", reached by
// CAN_ESCALATE[rewrite-resource-policy]. That edge is structural (no
// single change breaks it); the cut is on the edges out of the synthetic
// principal, priced where each Put* is granted. Every other edge is
// evaluated as usual: a bucket policy alone gives no kms:Decrypt.
// Item 40: the edge is built even when the principal already has the
// access. A cut of only its direct access would leave the rewrite, which
// gives the access back; with the edge in the graph the cut must break it
// too, and the check after the cut sees it. Dominance hides the path from
// the findings (DESIGN.md 8); its edges still enter the cut.
func (b *builder) rewriteResources() {
	b.rewrites = map[model.ID]map[string]*rewriteGrant{}
	for _, p := range slices.Concat(b.roles, b.users) {
		if p.Kind() == model.KindAccountRoot {
			continue // no policy restricts the root
		}
		grants := b.rewritable(p)
		if len(grants) == 0 {
			continue
		}
		node, _ := b.synthetic(model.KindRewritten, p, "", b.policies[p.ID()], b.boundaries[p.ID()])
		b.rewrites[node.ID()] = grants
		b.edge(p.ID(), node.ID(), graph.CanEscalate, "rewrite-resource-policy", rewriteDecision(grants), func(e *graph.Edge) {
			e.Evidence = []string{"may rewrite the resource policy of " + joinKeys(grants)}
			e.Fixes = []graph.Fix{} // structural: the cut is on the edges out of it
		})
	}
}

// rewritable: the resources whose policy p can rewrite, in its account,
// to reach a crown jewel (item 40: also one it already reaches).
func (b *builder) rewritable(p *model.Principal) map[string]*rewriteGrant {
	grants := map[string]*rewriteGrant{}
	for _, j := range b.opts.Jewels {
		if j.Kind() == model.KindS3Bucket && j.Account() == p.Account() {
			if g := b.rewriteBucket(p, j); g != nil {
				grants[j.ARN()] = g
			}
		}
		if how := readers()[j.Kind()]; how != nil && j.Account() == p.Account() {
			// A secret's or a parameter's resource policy (item 41).
			if g := b.rewriteVia(p, j.ARN(), j.Account(), b.policies[j.ID()], false, how.label,
				resourceGrant(p, how.actions[0], j.ARN()), putRequest{action: how.rewrite}); g != nil {
				grants[j.ARN()] = g
			}
		}
		if key, ok := b.resources[j.Encryption().KeyARN]; ok && key.Account() == p.Account() && grants[key.ARN()] == nil {
			if g := b.rewriteKey(p, key); g != nil {
				grants[key.ARN()] = g
			}
		}
	}
	return grants
}

func (b *builder) rewriteBucket(p *model.Principal, j *model.Resource) *rewriteGrant {
	return b.rewriteVia(p, j.ARN(), j.Account(), b.policies[j.ID()], false, "bucket policy",
		resourceGrant(p, "s3:GetObject", j.ARN()+"/*"), putRequest{action: "s3:PutBucketPolicy"})
}

func (b *builder) rewriteKey(p *model.Principal, key *model.Resource) *rewriteGrant {
	// A grant to itself: the grantee is the caller, for Decrypt, from a
	// direct call (KMS Developer Guide › kms:GranteePrincipal,
	// kms:GrantOperations, kms:GrantIsForAWSResource).
	grant := putRequest{action: "kms:CreateGrant", present: map[string][]string{
		"kms:GranteePrincipal": {p.Identity()}, "kms:GrantOperations": {"Decrypt"}, "kms:GrantIsForAWSResource": {"false"},
	}}
	return b.rewriteVia(p, key.ARN(), key.Account(), b.policies[key.ID()], true, "key policy",
		resourceGrant(p, "kms:Decrypt", "*"), putRequest{action: "kms:PutKeyPolicy"}, grant)
}

type putRequest struct {
	action  string
	present map[string][]string
}

// rewriteVia: the rewrite through any of puts (ALLOW, or UNKNOWN: never
// dropped); its fixes are every side of every granting put (all of them
// must go for the rewrite to stop).
func (b *builder) rewriteVia(p *model.Principal, resource, account string, res []*model.PolicyDocument, required bool, label string,
	doc *model.PolicyDocument, puts ...putRequest,
) *rewriteGrant {
	var fixes []graph.Fix
	var granting []string
	best := &eval.Decision{Verdict: eval.ImplicitDeny}
	set := b.identitySet(p, res, required)
	for _, put := range puts {
		req := &eval.Request{
			Principal: b.session(p), Action: put.action, Resource: resource, ResourceAccount: account,
			Context: b.context(p, put.action, resource, put.present),
		}
		d := eval.Evaluate(req, set)
		if !grants(d.Verdict) {
			continue
		}
		for i := range d.Unresolved {
			d.Unresolved[i].Reason = "for " + put.action + " on " + resource + ": " + d.Unresolved[i].Reason
		}
		if better(&d, best) {
			best = &d
		}
		t := &grantTarget{action: put.action, resource: resource, principal: p.Identity()}
		fixes = mergeFixes(fixes, b.policyFixes(graph.CanEscalate, req, set, p, resource, label, t, nil))
		granting = append(granting, put.action)
	}
	if !grants(best.Verdict) {
		return nil
	}
	// The step names what to take away (item 40): the rewrite, not the
	// access itself, so it reads apart from the principal's own edge.
	for i := range fixes {
		fixes[i].Policy += " (" + strings.Join(granting, ", ") + ")"
	}
	return &rewriteGrant{doc: doc, fixes: nonNil(fixes), decision: *best, actions: granting}
}

// rewriteDecision: the rewrite edge holds when any one rewrite does: the
// best of them, with what each UNKNOWN leaves undecided.
func rewriteDecision(grants map[string]*rewriteGrant) *eval.Decision {
	best := &eval.Decision{Verdict: eval.ImplicitDeny}
	var unresolved []eval.Unresolved
	for _, k := range sortedKeys(grants) {
		d := grants[k].decision
		unresolved = append(unresolved, d.Unresolved...)
		if better(&d, best) {
			best = &d
		}
	}
	out := *best
	if out.Verdict == eval.Unknown {
		out.Unresolved = unresolved
	}
	return &out
}

// mergeFixes: one fix per side, every grant of either.
func mergeFixes(into, add []graph.Fix) []graph.Fix {
	if into == nil {
		return slices.Clone(add)
	}
	for i := range add {
		k := slices.IndexFunc(into, func(f graph.Fix) bool { return f.Side == add[i].Side })
		if k < 0 {
			into = append(into, add[i])
			continue
		}
		mergeSide(&into[k], &add[i])
		if into[k].Kind == graph.FixNarrow || into[k].Kind == graph.FixRevoke {
			into[k].Cost = scoring.FixCost(graph.CanEscalate, "", into[k].Side, into[k].Kind)
		}
	}
	sortFixes(into)
	return into
}

// resourceGrant: the statement the principal would write for itself.
func resourceGrant(p *model.Principal, action, resource string) *model.PolicyDocument {
	d, _ := model.NewPolicyDocument(&model.PolicyInput{ // a fixed, valid document
		ID: "darb:rewritten:" + action + ":" + p.Identity(), Kind: model.PolicyResource, Version: model.Version2012,
		Statements: []*model.StatementInput{{
			Effect: model.EffectAllow, Action: []string{action}, Resource: []string{resource},
			Principal: model.NewPrincipalSpec(false, []model.PrincipalRef{{Type: model.PrincipalAWS, Value: p.Identity()}}),
		}},
	})
	return d
}

// resourceDocs: a resource's policies, with the grant a rewritten
// principal writes for itself.
func (b *builder) resourceDocs(who *model.Principal, id model.ID, arn string) []*model.PolicyDocument {
	docs := b.policies[id]
	if who != nil {
		if g, ok := b.rewrites[who.ID()][arn]; ok {
			return append(slices.Clone(docs), g.doc)
		}
	}
	return docs
}

// rewriteFixes: the fixes of an edge a rewritten principal has through a
// resource policy it rewrote.
func (b *builder) rewriteFixes(who *model.Principal, arn string) ([]graph.Fix, bool) {
	if who == nil {
		return nil, false
	}
	g, ok := b.rewrites[who.ID()][arn]
	if !ok {
		return nil, false
	}
	return slices.Clone(g.fixes), true
}

func sortedKeys(m map[string]*rewriteGrant) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func joinKeys(m map[string]*rewriteGrant) string {
	return strings.Join(sortedKeys(m), ", ")
}

// guard is the rewriter of a direct read or decrypt of a resource: nil when
// the rewrite is an edge of the graph (item 40: a role or user, other than
// the root, in the resource's account, rewriteResources), so the cut
// itself breaks it; the guard otherwise (a synthetic principal, another
// account: SCORING.md 4.2).
func (b *builder) guard(role *model.Principal, account string, rw *rewriter) *rewriter {
	if role != nil && role.Account() == account && role.Kind() != model.KindAccountRoot &&
		(role.Kind() == model.KindIAMRole || role.Kind() == model.KindIAMUser) {
		return nil
	}
	return rw
}

// requiresFor (item 41): role's rewrite of arn's policy, when role has one
// (its synthetic twin "with the policies it can rewrite"): a side of its
// direct access holds only together with removing it.
func (b *builder) requiresFor(role *model.Principal, arn string) *rewriteGrant {
	if role == nil {
		return nil
	}
	return b.rewrites[model.NewID(model.KindRewritten, role.Identity()+"|")][arn]
}

// withRequires sets the requirement on every side (and part) of fixes that
// does not remove the rewrite itself: a detach of every policy that grants
// the rewrite on that side removes it with the access (AdministratorAccess
// detached), and holds alone.
func withRequires(fixes []graph.Fix, g *rewriteGrant, role *model.Principal, arn string) []graph.Fix {
	if g == nil {
		return fixes
	}
	reqs := []graph.Requirement{{Remove: slices.Clone(g.actions), From: role.Identity(), On: arn, Unknown: g.decision.Verdict != eval.Allow}}
	for i := range fixes {
		if removesRewrite(&fixes[i], g) {
			continue
		}
		fixes[i].Requires = reqs
		for j := range fixes[i].With {
			fixes[i].With[j].Requires = reqs
		}
	}
	return fixes
}

// removesRewrite: fx's change takes the rewrite away on fx's side too:
// every part of the rewrite there is a detach or a resolve of a policy fx
// detaches or resolves (AdministratorAccess detached; an unknown managed
// policy resolved decides the rewrite with the access). A removed grant of
// one action never removes another's, so a known grant never covers it.
func removesRewrite(fx *graph.Fix, g *rewriteGrant) bool {
	if len(fx.Grants) > 0 {
		return false // its narrowed or revoked grant holds only with the rewrite gone
	}
	for i := range g.fixes {
		if rw := &g.fixes[i]; rw.Side == fx.Side {
			return covers(fx, rw)
		}
	}
	return false
}

// covers: every part of the rewrite's side rw is a detach or a resolve of
// a policy fx detaches or resolves.
func covers(fx, rw *graph.Fix) bool {
	if len(rw.Grants) > 0 || len(rw.Detach)+len(rw.Resolve) == 0 {
		return false
	}
	for _, d := range rw.Detach {
		if !slices.ContainsFunc(fx.Detach, func(x graph.Detach) bool { return x.Policy == d.Policy }) {
			return false
		}
	}
	for _, r := range rw.Resolve {
		if !slices.ContainsFunc(fx.Resolve, func(x graph.Resolution) bool { return x.Policy == r.Policy }) {
			return false
		}
	}
	return true
}
