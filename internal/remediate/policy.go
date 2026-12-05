package remediate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// policySide: a narrow fix adds an explicit Deny scoped to exactly this
// edge to a policy of the side (the legitimate scope of the broad grant is
// not in the input, so the grant itself is left as it is); a revoke fix
// removes the explicit grants, and denies what broad grants remain.
func (x *context) policySide(t *target, deny *model.StatementInput, why string) {
	deny.Sid, deny.Effect = x.sid, model.EffectDeny
	explicit, broad := x.grants(t)
	if x.fix.Kind == graph.FixNarrow || len(broad) > 0 {
		docs, reason := x.denyTargets()
		if len(docs) == 0 {
			x.todo("%s", reason)
			return
		}
		for _, doc := range docs {
			x.change.Edits = append(x.change.Edits, Edit{Op: OpAddStatement, Policy: doc, Statement: deny})
		}
		x.change.Why = why
	}
	if x.fix.Kind == graph.FixRevoke {
		for _, g := range explicit {
			x.change.Edits = append(x.change.Edits, x.revoke(g, t))
		}
		x.change.Why = "remove the explicit grant (" + x.fix.Policy + ")"
		if len(broad) > 0 {
			x.change.Why += " and " + why
		}
	}
}

// grants splits the side's granting statements into explicit and broad.
func (x *context) grants(t *target) (explicit, broad []graph.Grant) {
	for _, g := range x.fix.Grants {
		s := x.statement(g)
		if s != nil && t.names(s, x.fix.Side) {
			explicit = append(explicit, g)
		} else {
			broad = append(broad, g)
		}
	}
	return explicit, broad
}

// revoke removes the target from an explicit grant: the resource values
// naming it (identity side), the principal values (resource side), or the
// statement when it is bound to the target by its encryption context.
func (x *context) revoke(g graph.Grant, t *target) Edit {
	s := x.statement(g)
	if t.context != "" {
		return Edit{Op: OpRemoveStatement, Policy: g.Policy, Index: g.Statement}
	}
	if x.fix.Side == graph.SideIdentity {
		rs, _ := s.Resources()
		return Edit{Op: OpRemoveValues, Policy: g.Policy, Index: g.Statement, Element: "Resource", Values: slices.DeleteFunc(rs, func(r string) bool { return !t.namesResource(r) })}
	}
	spec, _ := s.Principal()
	var vals []string
	for _, r := range spec.Refs() {
		if r.Value == t.principal {
			vals = append(vals, r.Value)
		}
	}
	return Edit{Op: OpRemoveValues, Policy: g.Policy, Index: g.Statement, Element: "Principal", Values: vals}
}

// denyTarget: the policy the Deny goes in. On the identity side, a policy
// of the principal that no other principal uses (an inline policy); on a
// resource or trust side, the resource's own policy as written (not a
// documented default, which has no text to edit). A resource policy is the
// resource's own whatever its ID looks like: a snapshot's is
// "<ARN>#bucket-policy" or "<ARN>#key-policy", which the identity side's
// test took for a managed policy (item 28).
func (x *context) denyTarget() (doc, reason string) {
	for _, g := range x.fix.Grants {
		ok, why := x.canHold(g.Policy)
		if ok {
			return g.Policy, ""
		}
		reason = why
	}
	if reason == "" {
		reason = "no granting policy found for " + x.fix.Policy
	}
	return "", reason
}

// denyTargets: the policies the Deny goes in. On the identity side, every
// policy that grants the side, each with its own copy (review of item 45):
// the principal may delete or detach a policy of its own (no escalation:
// it only loses permissions), which takes that policy's grant with its
// copy, never a copy while another grant stays; a change of a policy's
// text (PutRolePolicy, CreatePolicyVersion) is an escalation of its own,
// which the same cut breaks. A granting policy that cannot hold a copy (a
// managed policy others use, a documented default) makes the change a step
// by hand. Elsewhere: the one policy denyTarget names.
func (x *context) denyTargets() (docs []string, reason string) {
	if x.fix.Side != graph.SideIdentity {
		doc, reason := x.denyTarget()
		if doc == "" {
			return nil, reason
		}
		return []string{doc}, ""
	}
	for _, g := range x.fix.Grants {
		if slices.Contains(docs, g.Policy) {
			continue
		}
		ok, why := x.canHold(g.Policy)
		if !ok {
			return nil, why + " (every policy that grants it needs its own Deny: " + x.from() +
				" could delete or detach a policy that held the only one)"
		}
		docs = append(docs, g.Policy)
	}
	if len(docs) == 0 {
		return nil, "no granting policy found for " + x.fix.Policy
	}
	return docs, ""
}

// canHold: a Deny can be added to policy id for this side: on a trust side
// the trust policy; on a resource side the resource's own policy as
// written; on the identity side a policy only this principal uses.
func (x *context) canHold(id string) (ok bool, reason string) {
	var aps []*model.AttachedPolicy
	for _, ap := range x.in.Inventory.Policies {
		if ap.Doc.ID() == id {
			aps = append(aps, ap)
		}
	}
	switch {
	case x.fix.Side == graph.SideTrust:
		return true, ""
	case len(aps) == 1 && aps[0].Default != "":
		return false, fmt.Sprintf("%s is a documented default (%s): write the policy out with the statement added", id, aps[0].Default)
	case x.fix.Side == graph.SideResource && len(aps) > 0:
		return true, "" // the resource's own policy
	case len(aps) == 1 && (!strings.HasPrefix(id, "arn:") || strings.Contains(id, "#inline/")):
		return true, ""
	}
	return false, fmt.Sprintf("%s is a managed policy used by %d principals: add the statement to an inline policy of %s instead", id, len(aps), x.from())
}

func (x *context) statement(g graph.Grant) *model.Statement {
	doc := Document(x.in.Inventory, g.Policy)
	if doc == nil {
		return nil
	}
	for _, s := range doc.Statements() {
		if s.Index() == g.Statement {
			return s
		}
	}
	return nil
}

// Document finds a policy document of the inventory by ID: an attached
// (identity, boundary or resource) policy or a trust policy.
func Document(inv *model.Inventory, id string) *model.PolicyDocument {
	for _, ap := range slices.Concat(inv.Policies, inv.Boundaries) {
		if ap.Doc.ID() == id {
			return ap.Doc
		}
	}
	for _, t := range inv.Trusts {
		if t.Policy() != nil && t.Policy().ID() == id {
			return t.Policy()
		}
	}
	return nil
}
