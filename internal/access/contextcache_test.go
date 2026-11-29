package access

import (
	"slices"
	"testing"

	"github.com/r3oof-900/darb/internal/eval/condition"
	"github.com/r3oof-900/darb/internal/model"
)

// The request context is cached per principal, action and region when the
// caller states no key (item 25). Same principal, action and region, two
// resources that differ in their encryption context and their tags: the
// cached context must be the one a fresh build gives, and a request that
// states resource keys (an encryption context, kms:ViaService) is never
// served from the cache.
func TestContextCacheIsResourceIndependent(t *testing.T) {
	role := model.NewPrincipal(model.KindIAMRole, "arn:aws:iam::111122223333:role/app", "111122223333", &model.SourceLocation{})
	b := &builder{opts: &Options{}, contexts: map[string]*condition.Context{}}
	a := "arn:aws:s3:::bucket-a/object"
	c := "arn:aws:s3:::bucket-c/object" // another bucket, other tags
	keys := []string{
		"aws:PrincipalArn", "aws:PrincipalAccount", "aws:SecureTransport", "aws:ViaAWSService", "aws:CalledVia",
		"aws:ResourceTag/DataClass", "kms:EncryptionContext:aws:s3:arn", "kms:ViaService", "s3:prefix", "aws:RequestedRegion",
	}
	same := func(x, y *condition.Context) bool {
		return !slices.ContainsFunc(keys, func(k string) bool {
			vx, vy := x.Lookup(k), y.Lookup(k)
			return vx.State != vy.State || !slices.Equal(vx.Values, vy.Values)
		}) && len(x.Choices()) == len(y.Choices())
	}
	cachedA := b.context(role, "s3:GetObject", a, nil)
	cachedC := b.context(role, "s3:GetObject", c, nil) // served from the cache
	if cachedA != cachedC {
		t.Fatal("same principal, action and region: one cached context")
	}
	if !same(cachedC, b.newContext(role, "s3:GetObject", c, nil)) {
		t.Fatal("the cached context differs from the one built for the other resource")
	}
	// Resource keys: never cached, each request gets its own.
	ecA := map[string][]string{"kms:EncryptionContext:aws:s3:arn": {"arn:aws:s3:::bucket-a"}, "kms:ViaService": {"s3.us-east-1.amazonaws.com"}}
	ecC := map[string][]string{"kms:EncryptionContext:aws:s3:arn": {"arn:aws:s3:::bucket-c"}, "kms:ViaService": {"s3.us-east-1.amazonaws.com"}}
	xa := b.context(role, "kms:Decrypt", "arn:aws:kms:us-east-1:111122223333:key/k", ecA)
	xc := b.context(role, "kms:Decrypt", "arn:aws:kms:us-east-1:111122223333:key/k", ecC)
	if got := xc.Lookup("kms:EncryptionContext:aws:s3:arn").Values; xa == xc || !slices.Equal(got, []string{"arn:aws:s3:::bucket-c"}) {
		t.Fatalf("a request stating an encryption context must not share another's context: %v", got)
	}
	if xa.Lookup("aws:ViaAWSService").Values[0] != "true" {
		t.Fatal("kms:ViaService makes a forward access session")
	}
	// Another region: another context.
	if b.context(role, "kms:Decrypt", "arn:aws:kms:eu-west-1:111122223333:key/k", nil) == b.context(role, "kms:Decrypt", "arn:aws:kms:us-east-1:111122223333:key/k", nil) {
		t.Fatal("two regions share a context")
	}
}
