package rules

import (
	"slices"
	"strings"
	"testing"
)

// TestConsole: each snapshot policy ID names its Console page and its
// read-only commands; an ID of another form names none.
func TestConsole(t *testing.T) {
	for id, want := range map[string]string{
		"arn:aws:iam::111122223333:role/app/payments-api#trust":                       "aws iam get-role --role-name payments-api --query Role.AssumeRolePolicyDocument",
		"arn:aws:iam::111122223333:user/dev#inline/p":                                 "aws iam get-user-policy --user-name dev --policy-name p",
		"arn:aws:iam::111122223333:policy/team/read":                                  "aws iam get-policy --policy-arn arn:aws:iam::111122223333:policy/team/read --query Policy.DefaultVersionId",
		"arn:aws:kms:eu-west-1:111122223333:key/abcd#key-policy":                      "aws kms get-key-policy --key-id arn:aws:kms:eu-west-1:111122223333:key/abcd --policy-name default --region eu-west-1",
		"arn:aws:kms:eu-west-1:111122223333:key/abcd#grant/g1":                        "aws kms list-grants --key-id arn:aws:kms:eu-west-1:111122223333:key/abcd --region eu-west-1",
		"arn:aws:s3:::data#bucket-policy":                                             "aws s3api get-bucket-policy --bucket data --query Policy --output text",
		"arn:aws:secretsmanager:us-east-1:111122223333:secret:db-abc#resource-policy": "aws secretsmanager get-resource-policy --secret-id arn:aws:secretsmanager:us-east-1:111122223333:secret:db-abc --region us-east-1",
		"aws_iam_role_policy.app":                                                     "",
	} {
		_, read := Console(id)
		got := ""
		if len(read) > 0 {
			got = strings.Join(read[0], " ")
		}
		if got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	if page, _ := Console("arn:aws:iam::111122223333:role/app/payments-api#trust"); !slices.Equal(page, []string{"IAM", "Roles", "payments-api", "Trust relationships"}) {
		t.Errorf("page %v", page)
	}
}
