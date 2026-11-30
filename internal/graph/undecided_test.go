package graph

import (
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/model"
)

// Item 29: what decides an unknown depends on where it comes from; a
// Terraform plan is suggested only for a value of a Terraform input.
func TestMissingOfByInputKind(t *testing.T) {
	for _, tc := range []struct {
		name      string
		u         Unknown
		want, not string
	}{
		{"a Terraform variable", Unknown{Policy: "p", Element: "Resource", Key: "", Reason: model.UnresolvedPlaceholder("var.bucket")}, "-var-file", ""},
		{"a value known after apply", Unknown{Policy: "p", Element: "Resource", Reason: model.UnresolvedPlaceholder("aws_s3_bucket.b.arn")}, "--plan", ""},
		{"darb's object key (a live policy granting a prefix)", Unknown{Policy: "arn:aws:iam::111122223333:user/ci#inline/inline", Element: "Resource", Reason: model.UnresolvedPlaceholder("object-key")}, "decide whether those objects hold the data", "--plan"},
		{"a user's key count (a snapshot)", Unknown{Policy: "arn:aws:iam::111122223333:user/u", Element: "Credentials", Key: "access key count", Reason: "not in the input"}, "credential report", "--plan"},
		{"anything else", Unknown{Policy: "p", Element: "X", Key: "k", Reason: "r"}, "decide X k of p: r", "--plan"},
	} {
		got := missingOf(&tc.u)
		if !strings.Contains(got, tc.want) || tc.not != "" && strings.Contains(got, tc.not) {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}
