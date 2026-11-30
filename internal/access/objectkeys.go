package access

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/eval/match"
	"github.com/r3oof-900/darb/internal/model"
)

// Item 39: the key of an object read is the caller's to choose. A grant on
// bucket/orders/* is a read of the bucket's data: the attacker names a key
// under orders/ that no Deny covers (with a Deny on orders/2024/*, the key
// orders/2025/x). The read and the decrypt share that key: the encryption
// context S3 sends without a Bucket Key is the object's ARN.

// anyKey is a key no policy names: runes of the Unicode private use area,
// which no pattern's literal holds, so a pattern matches it only through a
// '*'. Two runes, so a single '?' does not.
const anyKey = "\uE000\uE001"

// objectKey is one key the attacker may name, and what the read is then
// said to cover ("" for any object of the bucket).
type objectKey struct{ key, covers string }

// unresolvedKey: the key darb cannot choose (a pattern it cannot fill);
// its decision stays as unknown as the pattern.
func unresolvedKey() objectKey {
	return objectKey{key: model.UnresolvedPlaceholder("object-key")}
}

// objectKeys: the keys worth trying for objects of bucket: any key first,
// then one under each pattern the policies name on the bucket's objects (an
// Allow's Resource, or an aws:s3:arn encryption context value), each
// wildcard filled with fresh runes and, where the key stays non-empty, with
// nothing (a '?' takes one rune). If any key avoids every Deny, one of
// these does: a Deny that matches a key filled with fresh runes matches
// every key its pattern allows. A pattern darb cannot fill (an unresolved
// value, a policy variable) adds the unresolved key.
func objectKeys(bucket string, docs []*model.PolicyDocument) []objectKey {
	l := &keyList{bucket: bucket, keys: []objectKey{{key: anyKey}}}
	for _, d := range docs {
		for _, s := range d.Statements() {
			l.statement(s)
		}
	}
	if l.partial {
		l.push(unresolvedKey())
	}
	return l.keys
}

// keyList collects the keys of one bucket, each once.
type keyList struct {
	bucket  string
	keys    []objectKey
	partial bool // a pattern darb cannot fill names the bucket's objects
}

// statement offers the keys an Allow's Resource names and those of an
// aws:s3:arn encryption context condition (of any effect: a decrypt
// allowed under it, or denied outside it).
func (l *keyList) statement(s *model.Statement) {
	if rs, negated := s.Resources(); s.Effect() == model.EffectAllow && !negated {
		for _, r := range rs {
			l.add(r, true)
		}
	}
	for _, c := range s.Conditions() {
		if strings.EqualFold(c.Key(), "kms:EncryptionContext:aws:s3:arn") {
			for _, v := range c.Values() {
				l.add(v, strings.Contains(strings.ToLower(c.Operator()), "like"))
			}
		}
	}
}

func (l *keyList) push(k objectKey) {
	if !slices.ContainsFunc(l.keys, func(x objectKey) bool { return x.key == k.key }) {
		l.keys = append(l.keys, k)
	}
}

// add offers the keys of pattern p (like: a wildcard pattern, not a
// literal value of StringEquals).
func (l *keyList) add(p string, like bool) {
	rest, ok := strings.CutPrefix(p, l.bucket+"/")
	switch {
	case !ok:
		l.partial = l.partial || model.ContainsUnresolved(p)
		return
	case model.ContainsUnresolved(rest) || strings.Contains(rest, "${"):
		l.partial = true
		return
	case !like || !strings.ContainsAny(rest, "*?"):
		l.push(objectKey{key: rest, covers: "the object " + p})
		return
	}
	covers := "objects matching " + p
	if i := strings.IndexAny(rest, "*?"); i > 0 {
		covers = "objects under " + l.bucket + "/" + rest[:i]
	}
	l.push(objectKey{key: fill(rest, anyKey), covers: covers})
	if k := fill(rest, ""); k != "" {
		l.push(objectKey{key: k, covers: covers})
	}
}

// fill replaces each '*' of a key pattern with star and each '?' with one
// fresh rune.
func fill(pattern, star string) string {
	return strings.NewReplacer("*", star, "?", "\uE000").Replace(pattern)
}

// docsOf: every document of a policy set.
func docsOf(sets ...*eval.PolicySet) []*model.PolicyDocument {
	var out []*model.PolicyDocument
	for _, ps := range sets {
		if ps == nil {
			continue
		}
		out = append(out, slices.Concat(ps.Identity, ps.Resource, ps.Session)...)
		if ps.Boundary != nil {
			out = append(out, ps.Boundary)
		}
		for _, l := range slices.Concat(ps.SCPs, ps.RCPs) {
			out = append(out, l...)
		}
	}
	return out
}

// objectRead is the read of one object of a bucket, and the decrypt of it
// when the bucket's key is in the input.
type objectRead struct {
	key  objectKey
	req  *eval.Request
	read eval.Decision
	dec  *keyDecision
}

// keyDecision is kms:Decrypt by S3 for one object: the decision, the
// request whose sides are the fixes, and the key and its policy set.
type keyDecision struct {
	key    *model.Resource
	set    *eval.PolicySet
	result *eval.Decision
	fixReq *eval.Request
}

// chooseKey: the object the attacker reads (item 39): of the keys worth
// trying, the one whose read and decrypt together grant the most, then
// whose read does; any key first on a tie. false when no key is read.
func (b *builder) chooseKey(role *model.Principal, principal match.RequestPrincipal, j *model.Resource, set *eval.PolicySet) (*objectRead, bool) {
	key, keySet := b.bucketKey(role, j)
	var best *objectRead
	var bestRank [2]int
	for _, k := range objectKeys(j.ARN(), docsOf(set, keySet)) {
		object := j.ARN() + "/" + k.key
		o := &objectRead{key: k}
		o.req = &eval.Request{Principal: principal, Action: "s3:GetObject", Resource: object, ResourceAccount: j.Account(), Context: b.context(role, "s3:GetObject", object, bucketRegion(j))}
		o.read = eval.Evaluate(o.req, set)
		if role == nil || role.Account() != j.Account() {
			// RestrictPublicBuckets on a public policy keeps the bucket from
			// everyone but AWS services and the owner's own account: the
			// anonymous caller and every other account (item 12).
			o.read.Verdict = publicAccess(o.read.Verdict, b.restrictsPublic(j))
		}
		if !grants(o.read.Verdict) {
			continue
		}
		total := o.read.Verdict
		if key != nil {
			o.dec = b.decryptDecision(role, principal, j, key, keySet, object)
			total = both(total, o.dec.result.Verdict)
		}
		if rank := [2]int{total.Grants(), o.read.Verdict.Grants()}; best == nil || rank[0] > bestRank[0] || rank[0] == bestRank[0] && rank[1] > bestRank[1] {
			best, bestRank = o, rank
		}
	}
	return best, best != nil
}

// bucketKey: the customer managed key of a bucket encrypted with SSE-KMS,
// and the principal's policy set for it; nil when there is none to
// evaluate (no KMS, the AWS managed key, a key outside the input, or the
// anonymous caller, who cannot use a KMS key).
func (b *builder) bucketKey(role *model.Principal, j *model.Resource) (*model.Resource, *eval.PolicySet) {
	enc := j.Encryption()
	if role == nil || enc.KeyARN == "" || (enc.Type != "aws:kms" && enc.Type != "aws:kms:dsse") {
		return nil, nil
	}
	key, ok := b.resources[enc.KeyARN]
	if !ok {
		return nil, nil
	}
	return key, b.identitySet(role, b.resourceDocs(role, key.ID(), key.ARN()), true)
}

// decryptDecision evaluates kms:Decrypt by S3 for object. The encryption
// context aws:s3:arn is the bucket ARN with an S3 Bucket Key and the
// object ARN without (S3 User Guide › "Encryption context"): with a Bucket
// Key, a condition on an object prefix never matches. When the setting is
// unknown, both are tried and the result is definite only if they agree;
// when they do not, it is UNKNOWN and names the setting (BucketKeyElement).
func (b *builder) decryptDecision(role *model.Principal, principal match.RequestPrincipal, j, key *model.Resource, set *eval.PolicySet, object string) *keyDecision {
	contexts := map[model.Tri][]string{model.True: {j.ARN()}, model.False: {object}}[j.Encryption().BucketKey]
	if contexts == nil {
		contexts = []string{j.ARN(), object}
	}
	var result, granting *eval.Decision
	var req, grantReq *eval.Request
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
	return &keyDecision{key: key, set: set, result: result, fixReq: fixReq}
}
