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
