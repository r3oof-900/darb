package patch

import (
	"errors"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/remediate"
)

// A bucket read from the account (a snapshot or a live scan) is changed
// in the account: its TODO says so, not "not defined in Terraform"; a
// bucket of another file (a Terraform plan) keeps its TODO.
func TestRestrictPublicSaysWhereToChange(t *testing.T) {
	t.Parallel()
	const arn = "arn:aws:s3:::example-reports"
	p := &patcher{}
	account := model.NewResource(&model.ResourceInput{Kind: model.KindS3Bucket, ARN: arn, Source: model.APILocation(arn, "s3:GetBucketPolicy")})
	err := p.restrictPublic(&remediate.Edit{Op: remediate.OpRestrictPublic, Bucket: account})
	if !errors.Is(err, errTODO) || strings.Contains(err.Error(), "Terraform") ||
		!strings.Contains(err.Error(), "read from the account") ||
		!strings.Contains(err.Error(), "put-public-access-block --bucket example-reports") {
		t.Errorf("a bucket of the account: %v", err)
	}
	plan := model.NewResource(&model.ResourceInput{Kind: model.KindS3Bucket, ARN: arn, Source: model.FileLocation("plan.json", 0, 0, "aws_s3_bucket.reports")})
	err = p.restrictPublic(&remediate.Edit{Op: remediate.OpRestrictPublic, Bucket: plan})
	if !errors.Is(err, errTODO) || !strings.Contains(err.Error(), "is not defined in Terraform") {
		t.Errorf("a bucket of a plan: %v", err)
	}
}
