package rules

import (
	"strings"

	"github.com/r3oof-900/darb/internal/model"
)

// Console returns the Console page and read-only AWS CLI commands of a policy read
// from an account, by the ID the snapshot gives it; none for an ID of
// another form.
func Console(id string) (page []string, read [][]string) {
	base, part, _ := strings.Cut(id, "#")
	a := ParseARN(base)
	if a.Service == "iam" {
		return iamConsole(base, part, &a)
	}
	switch {
	case part == "key-policy" && a.Type == "key":
		return []string{"KMS", "Customer managed keys", a.Name, "Key policy"},
			[][]string{{"aws", "kms", "get-key-policy", "--key-id", base, "--policy-name", "default", "--region", a.Region}}
	case strings.HasPrefix("#"+part, model.GrantDocMarker) && a.Type == "key":
		return nil, [][]string{{"aws", "kms", "list-grants", "--key-id", base, "--region", a.Region}}
	case part == "bucket-policy" && a.Service == "s3":
		return []string{"S3", "Buckets", a.Name, "Permissions", "Bucket policy"},
			[][]string{{"aws", "s3api", "get-bucket-policy", "--bucket", a.Name, "--query", "Policy", "--output", "text"}}
	case part == "resource-policy" && a.Service == "secretsmanager":
		return []string{"Secrets Manager", "Secrets", a.Name, "Resource permissions"},
			[][]string{{"aws", "secretsmanager", "get-resource-policy", "--secret-id", base, "--region", a.Region}}
	case strings.HasPrefix(part, "resource-policy/") && a.Service == "ssm":
		return nil, [][]string{{"aws", "ssm", "get-resource-policies", "--resource-arn", base, "--region", a.Region}}
	}
	return nil, nil
}

// iamConsole: console for an IAM policy: a role's trust, an inline
// policy of a role, user or group, or a managed policy.
func iamConsole(base, part string, a *ARNParts) (page []string, read [][]string) {
	switch {
	case part == "trust" && a.Type == "role":
		return []string{"IAM", "Roles", a.Name, "Trust relationships"},
			[][]string{{"aws", "iam", "get-role", "--role-name", a.Name, "--query", "Role.AssumeRolePolicyDocument"}}
	case strings.HasPrefix(part, "inline/"):
		policy := strings.TrimPrefix(part, "inline/")
		switch a.Type {
		case "role":
			return []string{"IAM", "Roles", a.Name, "Permissions", policy},
				[][]string{{"aws", "iam", "get-role-policy", "--role-name", a.Name, "--policy-name", policy}}
		case "user":
			return []string{"IAM", "Users", a.Name, "Permissions", policy},
				[][]string{{"aws", "iam", "get-user-policy", "--user-name", a.Name, "--policy-name", policy}}
		case "group":
			return []string{"IAM", "User groups", a.Name, "Permissions", policy},
				[][]string{{"aws", "iam", "get-group-policy", "--group-name", a.Name, "--policy-name", policy}}
		}
	case part == "" && a.Type == "policy":
		return []string{"IAM", "Policies", a.Name}, [][]string{
			{"aws", "iam", "get-policy", "--policy-arn", base, "--query", "Policy.DefaultVersionId"},
			{"aws", "iam", "get-policy-version", "--policy-arn", base, "--version-id", "DEFAULT_VERSION_ID"},
		}
	}
	return nil, nil
}

// ARNParts are the parts of an ARN a read command needs: service, region,
// account, the resource type and the resource's last name.
type ARNParts struct{ Service, Region, Account, Type, Name string }

// ParseARN splits an ARN into ARNParts; zero for a string that is not one.
func ParseARN(s string) ARNParts {
	f := strings.SplitN(s, ":", 6)
	if len(f) < 6 || f[0] != "arn" {
		return ARNParts{}
	}
	p := ARNParts{Service: f[2], Region: f[3], Account: f[4]}
	res := f[5]
	switch f[2] {
	case "s3":
		p.Name = res
	case "secretsmanager":
		p.Type, p.Name, _ = strings.Cut(res, ":")
	default:
		typ, rest, _ := strings.Cut(res, "/")
		p.Type, p.Name = typ, rest[strings.LastIndex(rest, "/")+1:]
	}
	return p
}
