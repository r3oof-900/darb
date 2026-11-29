package eval

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/arn"
)

// Service-linked roles are protected (item 33): IAM rejects changing their
// trust policy, their permissions policies and their permissions boundary,
// whatever the caller's policies allow. The IAM API Reference lists
// UnmodifiableEntity, "The request was rejected because service-linked
// roles are protected AWS resources", for UpdateAssumeRolePolicy,
// AttachRolePolicy, DetachRolePolicy, PutRolePolicy, DeleteRolePolicy,
// PutRolePermissionsBoundary and DeleteRolePermissionsBoundary; the last
// two also say "You cannot set the boundary for a service-linked role".
// A service-linked role is recognised by its path, /aws-service-role/
// (the IAM User Guide's identifiers page gives
// arn:aws:iam::123456789012:role/aws-service-role/access-analyzer.amazonaws.com/AWSServiceRoleForAccessAnalyzer
// as a service-linked role's ARN; no page states the path as a rule).

// protectedActions: the role changes IAM refuses on a service-linked role.
func protectedActions() []string {
	return []string{
		"iam:updateassumerolepolicy", "iam:attachrolepolicy", "iam:detachrolepolicy", "iam:putrolepolicy",
		"iam:deleterolepolicy", "iam:putrolepermissionsboundary", "iam:deleterolepermissionsboundary",
	}
}

// ServiceLinkedRole reports whether a role ARN is a service-linked role's.
func ServiceLinkedRole(roleARN string) bool {
	a, err := arn.Parse(roleARN)
	return err == nil && a.Service == "iam" && strings.HasPrefix(a.Resource, "role/aws-service-role/")
}

// protectedChange: the request is one IAM refuses on a service-linked role.
func protectedChange(req *Request) bool {
	return slices.Contains(protectedActions(), strings.ToLower(req.Action)) && ServiceLinkedRole(req.Resource)
}
