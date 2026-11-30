package access

import (
	"slices"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/eval/match"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// nodeRoles adds NODE_ROLE: a pod reaches its node's instance role through
// IMDS when hostNetwork is set (unless IMDS is disabled), when IMDSv1 is
// allowed, or when the IMDSv2 hop limit lets the token response reach a
// container (>= 2).
func (b *builder) nodeRoles() {
	for _, w := range b.inv.Workloads {
		for _, ng := range b.inv.NodeGroups {
			role, ok := b.byARN[ng.RoleARN]
			if ng.Cluster != w.Cluster() || !ok {
				continue
			}
			state := imdsReachable(w.HostNetwork(), ng)
			if state == model.False {
				continue
			}
			verdict, conf := eval.Allow, graph.High
			if state == model.Unknown {
				verdict, conf = eval.Unknown, graph.Low
			}
			b.edge(w.ID(), role.ID(), graph.NodeRole, "", &eval.Decision{Verdict: verdict}, func(e *graph.Edge) {
				e.Confidence = conf
				e.Precondition = &graph.Precondition{Reason: "IMDS reachable from the pod (node group " + ng.Name + ")", State: state}
				e.Evidence = []string{"node group " + ng.Source.String()}
				e.Fixes = nodeRoleFixes(w, ng)
			})
		}
	}
}

func imdsReachable(hostNetwork bool, ng *model.NodeGroup) model.Tri {
	switch {
	case ng.HTTPEndpoint == "disabled":
		return model.False
	case ng.HTTPEndpoint == "" || ng.HTTPTokens == "":
		if hostNetwork && ng.HTTPEndpoint != "" {
			return model.True
		}
		return model.Unknown
	case hostNetwork, ng.HTTPTokens == "optional", ng.HopLimit >= 2:
		return model.True
	case ng.HopLimit == 0:
		return model.Unknown
	}
	return model.False
}

// reads adds CAN_READ, CAN_DECRYPT[for J] and the derived
// CAN_READ_PLAINTEXT from every role (and the anonymous principal) to every
// crown-jewel bucket (DESIGN.md §7.3).
func (b *builder) reads() {
	protected := map[string]bool{}
	for _, j := range b.opts.Jewels {
		if k := j.Encryption().KeyARN; k != "" {
			protected[k] = true
		}
		if j.Kind() == model.KindK8sSecret {
			b.g.Node(j.ID(), j.Kind(), j.ARN())
			b.k8sSecretReads(j)
			continue
		}
		how, ok := readers()[j.Kind()]
		if !ok {
			continue // a KMS key is a means to data, not a target (DESIGN.md 8.1)
		}
		b.g.Node(j.ID(), j.Kind(), j.ARN())
		for _, role := range slices.Concat(b.roles, b.users, b.order) {
			if how != nil {
				b.readSecret(role, j, how)
			} else {
				b.read(role, j)
			}
		}
		if how == nil {
			b.read(nil, j)
		}
	}
	b.publicReads()
	for _, j := range b.opts.Jewels {
		if j.Kind() == model.KindKMSKey && !protected[j.ARN()] {
			b.notes = append(b.notes, Note{
				Kind: "protected-data-outside-input", Subject: j.ARN(),
				Detail: "the key is a crown jewel but protects no resource in the input; the data it protects is outside the input and is not analysed",
			})
		}
	}
}

// publicReads (item 12): the anonymous caller's read of every bucket that
// is no crown jewel. A bucket it can really read (a public policy that
// RestrictPublicBuckets does not stop) gets a node and the anonymous
// caller's CAN_READ, whatever its classification, so DARB-POST-008 sees the
// grant reached; no path is listed to it, since paths end at jewels.
func (b *builder) publicReads() {
	jewels := map[model.ID]bool{}
	for _, j := range b.opts.Jewels {
		jewels[j.ID()] = true
	}
	for _, r := range b.inv.Resources {
		if r.Kind() != model.KindS3Bucket || jewels[r.ID()] || len(b.policies[r.ID()]) == 0 {
			continue
		}
		if grants(b.anonymousRead(r)) {
			b.g.Node(r.ID(), r.Kind(), r.ARN())
			b.read(nil, r)
		}
	}
}

// anonymousRead is the anonymous caller's s3:GetObject verdict on bucket j.
func (b *builder) anonymousRead(j *model.Resource) eval.Verdict {
	object := j.ARN() + "/" + model.UnresolvedPlaceholder("object-key")
	req := &eval.Request{Principal: match.RequestPrincipal{Kind: match.KindAnonymous}, Action: "s3:GetObject", Resource: object, ResourceAccount: j.Account(), Context: b.context(nil, "s3:GetObject", object, bucketRegion(j))}
	return publicAccess(eval.Evaluate(req, &eval.PolicySet{Resource: b.policies[j.ID()]}).Verdict, b.restrictsPublic(j))
}

// restrictsPublic: whether RestrictPublicBuckets stops a grant to a public
// principal on j: only a public policy is restricted (S3 User Guide › The
// meaning of "public"), so a policy limited to fixed values (a fixed
// aws:SourceIp) is not.
func (b *builder) restrictsPublic(j *model.Resource) model.Tri {
	public := model.False
	for _, d := range b.policies[j.ID()] {
		public = public.Or(PublicPolicy(d))
	}
	return public.And(b.inv.RestrictPublic(j))
}

// readers: how each AWS data kind is read; nil for S3 (read).
func readers() map[model.NodeKind]*secretRead {
	return map[model.NodeKind]*secretRead{
		model.KindS3Bucket: nil, model.KindSecret: secretsManagerRead(), model.KindSSMParameter: parameterRead(),
	}
}

// read evaluates one principal (nil: anonymous) against one bucket.
func (b *builder) read(role *model.Principal, j *model.Resource) {
	from := AnonymousID()
	principal := match.RequestPrincipal{Kind: match.KindAnonymous}
	var set *eval.PolicySet
	if role == nil {
		b.g.Node(from, model.KindAnonymous, Anonymous)
		set = &eval.PolicySet{Resource: b.policies[j.ID()]}
	} else {
		from, principal = role.ID(), b.session(role)
		set = b.identitySet(role, b.resourceDocs(role, j.ID(), j.ARN()), false)
	}
	object := j.ARN() + "/" + model.UnresolvedPlaceholder("object-key")
	req := &eval.Request{Principal: principal, Action: "s3:GetObject", Resource: object, ResourceAccount: j.Account(), Context: b.context(role, "s3:GetObject", object, bucketRegion(j))}
	read := eval.Evaluate(req, set)
	if role == nil || role.Account() != j.Account() {
		// RestrictPublicBuckets on a public policy keeps the bucket from
		// everyone but AWS services and the owner's own account: the
		// anonymous caller and every other account (item 12).
		read.Verdict = publicAccess(read.Verdict, b.restrictsPublic(j))
	}
	if !grants(read.Verdict) {
		return
	}
	rewrite := b.guard(role, j.Account(), b.rewriter(role, j.ARN(), j.Account(), b.policies[j.ID()], false, "s3:PutBucketPolicy"))
	readEdge := b.edge(from, j.ID(), graph.CanRead, sub(role), &read, func(e *graph.Edge) {
		e.Fixes = withRequires(nonNil(b.policyFixes(graph.CanRead, req, set, role, j.ARN(), "bucket policy",
			&grantTarget{action: "s3:GetObject", prefix: j.ARN() + "/", principal: identityOf(role)}, rewrite)), b.requiresFor(role, j.ARN()), role, j.ARN())
		if fx, ok := b.rewriteFixes(role, j.ARN()); ok {
			e.Fixes = fx
		}
	})
	under := []graph.EdgeID{readEdge}
	verdict := read.Verdict
	enc := j.Encryption()
	switch enc.Type {
	case "AES256", "none":
	case "aws:kms", "aws:kms:dsse":
		dec, edge, ok := b.decrypt(role, principal, j)
		if !ok {
			return
		}
		verdict = both(verdict, dec)
		under = append(under, edge)
	default:
		verdict = both(verdict, eval.Unknown) // encryption not in the input
	}
	if !grants(verdict) {
		return
	}
	b.edge(from, j.ID(), graph.CanReadPlaintext, sub(role), &eval.Decision{Verdict: verdict}, func(e *graph.Edge) {
		e.Under = under
		e.Evidence = nil
		if slices.Contains(j.Defaulted(), model.DefaultS3Encryption) {
			e.Defaults = []string{model.DefaultS3Encryption}
		}
	})
}

func sub(role *model.Principal) string {
	if role == nil {
		return "public"
	}
	return ""
}

// publicAccess: RestrictPublicBuckets blocks access granted to public
// principals (S3 User Guide › Blocking public access); unknown leaves it unknown.
func publicAccess(v eval.Verdict, restrict model.Tri) eval.Verdict {
	switch {
	case !grants(v) || restrict == model.False:
		return v
	case restrict == model.True:
		return eval.ImplicitDeny
	}
	return both(v, eval.Unknown)
}

// decrypt evaluates kms:Decrypt by S3 for this bucket. The encryption context
// aws:s3:arn is the bucket ARN with an S3 Bucket Key and the object ARN
// without (S3 User Guide › "Encryption context"); when the Bucket Key setting
// is unknown, both are tried and the result is definite only if they agree;
// when they do not, the edge is UNKNOWN and names the setting
// (BucketKeyElement).
func (b *builder) decrypt(role *model.Principal, principal match.RequestPrincipal, j *model.Resource) (eval.Verdict, graph.EdgeID, bool) {
	enc := j.Encryption()
	if enc.KeyARN == "" {
		return b.awsManagedKey(role, j)
	}
	key, ok := b.resources[enc.KeyARN]
	if !ok || role == nil {
		return eval.ImplicitDeny, 0, false // anonymous cannot use a KMS key; a key outside the input is not analysed
	}
	object := j.ARN() + "/" + model.UnresolvedPlaceholder("object-key")
	contexts := map[model.Tri][]string{model.True: {j.ARN()}, model.False: {object}}[enc.BucketKey]
	if contexts == nil {
		contexts = []string{j.ARN(), object}
	}
	var result, granting *eval.Decision
	var req, grantReq *eval.Request
	set := b.identitySet(role, b.resourceDocs(role, key.ID(), key.ARN()), true)
	for _, c := range contexts {
		req = &eval.Request{
			Principal: principal, Action: "kms:Decrypt", Resource: key.ARN(), ResourceAccount: key.Account(),
			Context: b.context(role, "kms:Decrypt", key.ARN(), s3Decrypt(role, j, c)),
		}
		d := eval.Evaluate(req, set)
		if granting == nil || d.Verdict.Grants() > granting.Verdict.Grants() {
			granting, grantReq = &d, req
		}
		if result == nil {
			result = &d
		} else if result.Verdict != d.Verdict {
			result.Verdict = both(either(result.Verdict, d.Verdict), eval.Unknown)
			// The two contexts decide differently: the Bucket Key setting is
			// what is undecided (DESIGN.md §6.2: every unknown is named).
			result.Unresolved = append(result.Unresolved, eval.Unresolved{
				PolicyID: j.ARN(), Element: BucketKeyElement, Key: "bucket_key_enabled",
				Reason: "kms:Decrypt is granted under one encryption context S3 may send and not under the other",
			})
		}
	}
	// The sides are those of the context under which the decrypt is
	// granted (with the Bucket Key setting unknown, the last context tried
	// may be the one that grants nothing: its fix would name no statement).
	fixReq := grantReq
	if !grants(result.Verdict) {
		if u, same, ok := crossAccountGrant(req, set); ok {
			// The sides are those of the grant's own decision: the
			// grantee's identity policies, which grant nothing here, are no
			// fix (a Deny there would be, but that is a new statement).
			result.Verdict, result.Unresolved, fixReq = eval.Unknown, append(result.Unresolved, u), same
		}
	}
	if !grants(result.Verdict) {
		return result.Verdict, 0, false
	}
	b.g.Node(key.ID(), key.Kind(), key.ARN())
	rewrite := b.guard(role, key.Account(), b.rewriter(role, key.ARN(), key.Account(), b.policies[key.ID()], true, "kms:PutKeyPolicy", "kms:CreateGrant"))
	e := b.edge(role.ID(), key.ID(), graph.CanDecrypt, "", result, func(e *graph.Edge) {
		e.For = b.node(j.ID())
		e.Fixes = withRequires(nonNil(b.policyFixes(graph.CanDecrypt, fixReq, set, role, key.ARN(), "key policy",
			&grantTarget{action: "kms:Decrypt", principal: identityOf(role), context: j.ARN()}, rewrite)), b.requiresFor(role, key.ARN()), role, key.ARN())
		if fx, ok := b.rewriteFixes(role, key.ARN()); ok {
			e.Fixes = fx
		}
	})
	return result.Verdict, e, true
}

// awsManagedKey: SSE-KMS with the AWS managed key aws/s3, whose key policy
// lets principals of the account use it through S3; principals of another
// account cannot.
func (b *builder) awsManagedKey(role *model.Principal, j *model.Resource) (eval.Verdict, graph.EdgeID, bool) {
	if role == nil || model.ContainsUnresolved(role.Account()) || model.ContainsUnresolved(j.Account()) || j.Account() == "" {
		if role != nil {
			return eval.Unknown, b.readOnlyKeyEdge(role, j, eval.Unknown), true
		}
		return eval.ImplicitDeny, 0, false
	}
	if role.Account() != j.Account() {
		return eval.ImplicitDeny, 0, false
	}
	return eval.Allow, b.readOnlyKeyEdge(role, j, eval.Allow), true
}

func (b *builder) readOnlyKeyEdge(role *model.Principal, j *model.Resource, v eval.Verdict) graph.EdgeID {
	id := model.NewID(model.KindKMSKey, "aws/s3@"+j.Account())
	b.g.Node(id, model.KindKMSKey, "alias/aws/s3 ("+j.Account()+")")
	return b.edge(role.ID(), id, graph.CanDecrypt, "aws-managed", &eval.Decision{Verdict: v}, func(e *graph.Edge) { e.For = b.node(j.ID()) })
}

// nonNil marks "no single change breaks it" (an empty list) apart from
// "not computed" (nil, which takes the default fixes).
// identityOf: the principal's ARN; "" for the anonymous caller (nil), which
// only a Principal "*" grants: never explicit.
func identityOf(p *model.Principal) string {
	if p == nil {
		return ""
	}
	return p.Identity()
}

func nonNil(fs []graph.Fix) []graph.Fix {
	if fs == nil {
		return []graph.Fix{}
	}
	return fs
}

// BucketKeyElement marks an UNKNOWN decrypt whose result depends on the
// bucket's S3 Bucket Key setting, which the input does not state.
const BucketKeyElement = "BucketKey"

// KMSGrantElement marks an UNKNOWN decrypt that rests on a KMS grant to a
// principal of another account with no IAM allow in its own account.
const KMSGrantElement = "KMSGrant"

// crossAccountGrant: a grant to a principal of another account. Cross-
// account use of a key "requires permission in the key policy of the KMS
// key and in an IAM policy in the external user's account", yet the same
// page says external users cannot use the key "until you attach IAM
// policies that delegate those permissions, or use grants" (KMS Developer
// Guide › Allowing users in other accounts to use a KMS key): the
// documentation does not settle whether a grant alone suffices across
// accounts. So, decided after v0.1.0-rc.1, the decision is UNKNOWN when it
// is not granting, the principal is in another account, a grant would
// allow it in the key's own account, and no explicit Deny refuses it.
func crossAccountGrant(req *eval.Request, set *eval.PolicySet) (eval.Unresolved, *eval.Request, bool) {
	if req == nil || req.Principal.Account == "" || req.Principal.Account == req.ResourceAccount {
		return eval.Unresolved{}, nil, false
	}
	var grantDocs []*model.PolicyDocument
	for _, d := range set.Resource {
		if model.IsGrantDoc(d.ID()) {
			grantDocs = append(grantDocs, d)
		}
	}
	if len(grantDocs) == 0 {
		return eval.Unresolved{}, nil, false
	}
	same := *req
	same.ResourceAccount = req.Principal.Account
	onlyGrants := *set
	onlyGrants.Resource = grantDocs
	if !grants(eval.Evaluate(&same, &onlyGrants).Verdict) || eval.Evaluate(&same, set).Verdict == eval.Deny {
		return eval.Unresolved{}, nil, false
	}
	return eval.Unresolved{
		PolicyID: grantDocs[0].ID(), Element: KMSGrantElement, Key: req.Principal.ARN,
		Reason: "a KMS grant to a principal of another account, which has no IAM policy allowing it there",
	}, &same, true
}
