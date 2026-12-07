package patch

import (
	"fmt"
	"strings"
)

// owner is the IAM role, user or group an inline policy of an account is
// on: its account, kind ("role", "user" or "group", as the IAM API names
// it: put-role-policy, --user-name), name and ARN.
type owner struct {
	account, kind, name, arn string
	list                     detailList
}

// detailList: where an authorization-details document lists the kind and
// each one's inline policies.
type detailList struct{ details, policies, nameKey string }

var detailLists = map[string]detailList{
	"role":  {"RoleDetailList", "RolePolicyList", "RoleName"},
	"user":  {"UserDetailList", "UserPolicyList", "UserName"},
	"group": {"GroupDetailList", "GroupPolicyList", "GroupName"},
}

// ownerOf: the owner of arn:<partition>:iam::<account>:<kind>/<path/><name>;
// false when arn is not a role, user or group.
func ownerOf(arn string) (owner, bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[2] != "iam" {
		return owner{}, false
	}
	kind, rest, ok := strings.Cut(parts[5], "/")
	list, known := detailLists[kind]
	if !ok || !known || rest == "" {
		return owner{}, false
	}
	return owner{account: parts[4], kind: kind, name: rest[strings.LastIndex(rest, "/")+1:], arn: arn, list: list}, true
}

// is reports whether an entry of the owner's detail list is the owner: by
// its Arn when the entry has one, else by its name.
func (o *owner) is(entry map[string]any) bool {
	if a, ok := entry["Arn"].(string); ok && a != "" {
		return a == o.arn
	}
	return entry[o.list.nameKey] == o.name
}

// accountPolicy says what a policy of an account that is not an inline
// policy is, and the API that replaces it, for a TODO (the policy's ID:
// a managed policy's ARN, or "<resource ARN>#<which policy>").
func accountPolicy(id string) string {
	res, which, _ := strings.Cut(id, "#")
	switch {
	case which == "":
		return id + " is a managed policy of the account: create a new policy version by hand"
	case which == "trust":
		return fmt.Sprintf("the trust policy of role %s: replace it with aws iam update-assume-role-policy", res)
	case which == "bucket-policy":
		return fmt.Sprintf("the bucket policy of %s: replace it with aws s3api put-bucket-policy", res)
	case which == "key-policy":
		return fmt.Sprintf("the key policy of KMS key %s: replace it with aws kms put-key-policy", res)
	case which == "resource-policy":
		return fmt.Sprintf("the resource policy of secret %s: replace it with aws secretsmanager put-resource-policy", res)
	case strings.HasPrefix(which, "resource-policy/"):
		return fmt.Sprintf("a resource policy of parameter %s: replace it with aws ssm put-resource-policy", res)
	}
	return id + " is a policy of the account: change it by hand"
}
