package patch

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/iampolicy"
	"github.com/r3oof-900/darb/internal/model"
)

func TestOwnerOf(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:iam::111122223333:role/app":            "111122223333 role app",
		"arn:aws:iam::111122223333:role/svc/team/app":   "111122223333 role app",
		"arn:aws:iam::111122223333:user/reports":        "111122223333 user reports",
		"arn:aws-cn:iam::111122223333:group/ops/admins": "111122223333 group admins",
	} {
		o, ok := ownerOf(arn)
		if got := o.account + " " + o.kind + " " + o.name; !ok || got != want {
			t.Errorf("%s: %q %v, want %q", arn, got, ok, want)
		}
	}
	for _, arn := range []string{
		"arn:aws:iam::111122223333:policy/p",
		"arn:aws:s3:::bucket",
		"arn:aws:iam::111122223333:role/",
		"not an arn",
	} {
		if _, ok := ownerOf(arn); ok {
			t.Errorf("%s is not a role, user or group", arn)
		}
	}
}

// A group's inline policy is changed in GroupDetailList, not in a role of
// the same name (the IAM API names them apart).
func TestSetInlinePolicyOfAGroup(t *testing.T) {
	const details = `{
	  "RoleDetailList": [{"RoleName": "ops", "Arn": "arn:aws:iam::111122223333:role/ops",
	    "RolePolicyList": [{"PolicyName": "inline", "PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}}]}],
	  "GroupDetailList": [{"GroupName": "ops", "Arn": "arn:aws:iam::111122223333:group/ops",
	    "GroupPolicyList": [{"PolicyName": "inline", "PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}}]}]
	}`
	var root map[string]any
	if err := json.Unmarshal([]byte(details), &root); err != nil {
		t.Fatal(err)
	}
	o, _ := ownerOf("arn:aws:iam::111122223333:group/ops")
	doc, err := iampolicy.Parse([]byte(`{"Version": "2012-10-17", "Statement": []}`), &iampolicy.Options{ID: "arn:aws:iam::111122223333:group/ops#inline/inline", Kind: model.PolicyIdentity})
	if err != nil {
		t.Fatal(err)
	}
	found, err := setInlinePolicy(root, &o, "inline", doc)
	if err != nil || !found {
		t.Fatalf("found %v, %v", found, err)
	}
	out, _ := json.Marshal(root)
	got := string(out)
	if !strings.Contains(got, `"GroupPolicyList":[]`) || !strings.Contains(got, `"RolePolicyList":[{`) {
		t.Errorf("the group's policy goes, the role's stays: %s", got)
	}
}

func TestAccountPolicyNamesWhatItIs(t *testing.T) {
	for id, want := range map[string]string{
		"arn:aws:iam::111122223333:policy/p":                                     "arn:aws:iam::111122223333:policy/p is a managed policy of the account: create a new policy version by hand",
		"arn:aws:iam::111122223333:role/app#trust":                               "the trust policy of role arn:aws:iam::111122223333:role/app: replace it with aws iam update-assume-role-policy",
		"arn:aws:s3:::data#bucket-policy":                                        "the bucket policy of arn:aws:s3:::data: replace it with aws s3api put-bucket-policy",
		"arn:aws:kms:us-east-1:111122223333:key/k#key-policy":                    "the key policy of KMS key arn:aws:kms:us-east-1:111122223333:key/k: replace it with aws kms put-key-policy",
		"arn:aws:secretsmanager:us-east-1:111122223333:secret:s#resource-policy": "the resource policy of secret arn:aws:secretsmanager:us-east-1:111122223333:secret:s: replace it with aws secretsmanager put-resource-policy",
		"arn:aws:ssm:us-east-1:111122223333:parameter/p#resource-policy/0":       "a resource policy of parameter arn:aws:ssm:us-east-1:111122223333:parameter/p: replace it with aws ssm put-resource-policy",
		"arn:aws:iam::111122223333:role/app#other":                               "arn:aws:iam::111122223333:role/app#other is a policy of the account: change it by hand",
	} {
		if got := accountPolicy(id); got != want {
			t.Errorf("%s:\n got %q\nwant %q", id, got, want)
		}
	}
}

// A Kubernetes object read from a live cluster has no manifest: its change
// is a TODO naming the object and what to change in the cluster (before
// 8.6a, reading the empty file name failed the whole remediation).
func TestLiveClusterObjectIsATODO(t *testing.T) {
	p := &patcher{files: map[string]*text{}, res: &Result{}}
	src := model.FileLocation("", 0, 0, "Deployment/prod/api")
	_, err := p.manifest(&src, "remove hostNetwork from its pod spec in the cluster")
	if kept := p.keep(err); kept != nil {
		t.Fatalf("a TODO, not an error: %v", kept)
	}
	want := "Deployment/prod/api was read from a live cluster, not a manifest: remove hostNetwork from its pod spec in the cluster"
	if len(p.res.TODO) != 1 || p.res.TODO[0] != want {
		t.Errorf("got %q\nwant %q", p.res.TODO, want)
	}
}
