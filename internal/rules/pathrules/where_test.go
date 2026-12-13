package pathrules

import (
	"slices"
	"strings"
	"testing"
)

// TestActionLines: the lines under "Action" whose pattern matches an
// action of the step, single or listed, wildcards and case aside; never a
// NotAction or another element's line.
func TestActionLines(t *testing.T) {
	js := strings.Join([]string{
		`{`,
		`  "Effect": "Allow",`,
		`  "Action": [`,
		`    "s3:ListBucket",`,
		`    "KMS:Decrypt*"`,
		`  ],`,
		`  "Resource": "kms:Decrypt"`,
		`}`,
	}, "\n")
	if got := actionLines(js, []string{"kms:Decrypt"}); !slices.Equal(got, []int{5}) {
		t.Errorf("list: %v", got)
	}
	one := "{\n  \"Action\": \"kms:*\",\n  \"NotAction\": \"kms:Decrypt\"\n}"
	if got := actionLines(one, []string{"kms:Decrypt"}); !slices.Equal(got, []int{2}) {
		t.Errorf("single: %v", got)
	}
	if got := actionLines(one, nil); got != nil {
		t.Errorf("no actions: %v", got)
	}
}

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
		_, read := console(id)
		got := ""
		if len(read) > 0 {
			got = strings.Join(read[0], " ")
		}
		if got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	if page, _ := console("arn:aws:iam::111122223333:role/app/payments-api#trust"); !slices.Equal(page, []string{"IAM", "Roles", "payments-api", "Trust relationships"}) {
		t.Errorf("page %v", page)
	}
}

// TestKubectlGet: a Kubernetes identity's read command; none for another.
func TestKubectlGet(t *testing.T) {
	got := kubectlGet("k8s:arn:aws:eks:us-east-1:111122223333:cluster/prod/payments/Deployment/api")
	if len(got) != 1 || strings.Join(got[0], " ") != "kubectl get deployment api -n payments -o yaml" {
		t.Errorf("%v", got)
	}
	if kubectlGet("api") != nil {
		t.Error("not an identity")
	}
	if got := kubectlAddress("Service/payments/api"); len(got) != 1 || strings.Join(got[0], " ") != "kubectl get service api -n payments -o yaml" {
		t.Errorf("address: %v", got)
	}
	if kubectlAddress("Service/api") != nil {
		t.Error("not an address")
	}
}
