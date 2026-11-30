package model

import "testing"

// Item 12: IgnorePublicAcls combines as RestrictPublicBuckets does, and an
// account is "off" only when all four settings are known false.
func TestIgnorePublicAndOff(t *testing.T) {
	b := NewResource(&ResourceInput{Kind: KindS3Bucket, ARN: "arn:aws:s3:::b", Account: "1", S3: S3Settings{IgnorePublicAcls: False}})
	inv := &Inventory{AccountBlocks: []*AccountPublicAccessBlock{{Account: "1", IgnorePublicAcls: True}}}
	if inv.IgnorePublic(b) != True {
		t.Error("the account's IgnorePublicAcls applies to its buckets")
	}
	off := AccountPublicAccessBlock{BlockPublicAcls: False, IgnorePublicAcls: False, BlockPublicPolicy: False, RestrictPublicBuckets: False}
	if !off.Off() {
		t.Error("all four false is off")
	}
	for _, set := range []func(*AccountPublicAccessBlock){
		func(a *AccountPublicAccessBlock) { a.BlockPublicAcls = True },
		func(a *AccountPublicAccessBlock) { a.IgnorePublicAcls = Unknown },
		func(a *AccountPublicAccessBlock) { a.BlockPublicPolicy = True },
		func(a *AccountPublicAccessBlock) { a.RestrictPublicBuckets = Unknown },
	} {
		a := off
		set(&a)
		if a.Off() {
			t.Errorf("%+v is not off", a)
		}
	}
}

// Item 29: darb's own placeholders say what decides them; an input value's
// placeholder is not one of them.
func TestDarbUnknown(t *testing.T) {
	for _, id := range []string{"object-key", "region", "name", "bucket-region", "oidc_issuer_of_cluster_x"} {
		if d, ok := DarbUnknown(id); !ok || d == "" {
			t.Errorf("%s: %q %t", id, d, ok)
		}
	}
	if _, ok := DarbUnknown("var.bucket"); ok {
		t.Error("a Terraform variable is an input value")
	}
}
