package remediate

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// ownActions: the actions an edge of this kind needs itself; a side of a
// rewritten principal's edge that grants none of them is cut where the
// rewrite's Put* is granted (access.rewriteFixes, SCORING.md 4.2).
func ownActions(k graph.Kind) []string {
	if k == graph.CanDecrypt {
		return []string{"kms:Decrypt"}
	}
	return []string{"s3:GetObject", "secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"}
}

// rewrites: the edge is a rewritten principal's, and its side is the
// rewrite's: the actions to take away are its Put*s, not the access.
func (x *context) rewrites() bool {
	if x.g.Node(x.e.From).Kind != model.KindRewritten || len(x.fix.Actions) == 0 {
		return false
	}
	own := ownActions(x.e.Kind)
	return !slices.ContainsFunc(x.fix.Actions, func(a string) bool { return slices.Contains(own, a) })
}

// rewrite (review of item 45): the change takes the rewrite away from the
// principal: a narrow denies its Put*s on the resource (in the principal's
// own policy, or to it in the resource's policy); a revoke removes the
// explicit grants of them. A Deny of the access itself in the resource
// policy would not hold: the principal may rewrite that policy.
func (x *context) rewrite() {
	resource, role := x.to(), x.from()
	actions := slices.Clone(x.fix.Actions)
	slices.Sort(actions)
	t := &target{action: actions[0], resource: resource, principal: role}
	what := strings.Join(actions, ", ")
	if x.fix.Side == graph.SideIdentity {
		x.policySide(t, &model.StatementInput{Action: actions, Resource: []string{resource}},
			"deny "+what+" on "+resource+" to "+role+": it can no longer rewrite that policy")
		return
	}
	scope := resource
	if x.e.Kind == graph.CanDecrypt {
		scope = "*" // a key policy names its key as "*"
	}
	x.policySide(t, &model.StatementInput{Principal: awsPrincipal(role), Action: actions, Resource: []string{scope}},
		"deny "+what+" to "+role+" in the policy of "+resource+": it can no longer rewrite that policy")
}
