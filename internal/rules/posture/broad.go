package posture

import (
	"maps"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/eval/match"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// BroadGrant is the rule of a sensitive action granted on every resource, or to every
// principal (DESIGN.md §8.1, decided in the Phase 5 review). A remediation
// that only blocks one path (a mitigation) leaves the grant; this finding
// keeps it visible, so the scan is not clean while it exists.
const BroadGrant = "DARB-POST-008"

// sensitiveActions read data or take an identity.
func sensitiveActions() []string {
	return []string{"kms:Decrypt", "sts:AssumeRole", "iam:PassRole", "s3:GetObject", "secretsmanager:GetSecretValue", "ssm:GetParameter"}
}

// orgOnlyKeys scope a grant to an organization or account, not to a target:
// a statement with only these conditions is still broad.
func orgOnlyKeys() []string {
	return []string{
		"aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount",
		"aws:resourceorgid", "aws:resourceorgpaths", "aws:resourceaccount", "aws:sourceaccount", "aws:sourceorgid",
	}
}

// covered: the sensitive actions the statement allows (definitely).
func covered(s *model.Statement) []string {
	acts, negated := s.Actions()
	var out []string
	for _, a := range sensitiveActions() {
		m := match.Action(acts, a)
		if negated {
			m = m.Not()
		}
		if m == model.True {
			out = append(out, a)
		}
	}
	return out
}

// onlyOrgConditions: no condition, or only organization/account keys.
func onlyOrgConditions(s *model.Statement) bool {
	return !slices.ContainsFunc(s.Conditions(), func(c model.Condition) bool {
		return !slices.Contains(orgOnlyKeys(), strings.ToLower(c.Key()))
	})
}

// everyResource: a Resource of "*", or an ARN pattern whose resource part
// is "*", "*/*" or "<type>/*" for a resource type of a non-S3 service
// (every resource of that type); NotResource is broad too.
func everyResource(s *model.Statement) bool {
	rs, negated := s.Resources()
	if negated {
		return true
	}
	return slices.ContainsFunc(rs, func(r string) bool {
		if r == "*" {
			return true
		}
		parts := strings.SplitN(r, ":", 6)
		if len(parts) < 6 {
			return false
		}
		res := parts[5]
		if res == "*" || res == "*/*" {
			return true
		}
		// "<type>/*": every resource of a type. S3 has no type prefix: the
		// part before the slash is a bucket name ("b/*" is one bucket).
		typ, rest, found := strings.Cut(res, "/")
		return parts[2] != "s3" && found && rest == "*" && slices.Contains(resourceTypes(), typ)
	})
}

// resourceTypes are the ARN resource-type prefixes of the sensitive actions'
// services ("key/*" is every KMS key, "role/*" every role).
func resourceTypes() []string {
	return []string{"key", "alias", "role", "user", "policy", "secret", "parameter"}
}

// everyPrincipal: Principal "*" or {"AWS": "*"}.
func everyPrincipal(s *model.Statement) bool {
	spec, negated := s.Principal()
	if spec == nil || negated {
		return false
	}
	return spec.Wildcard() || slices.ContainsFunc(spec.Refs(), func(r model.PrincipalRef) bool { return r.Value == "*" })
}

// boundaryKeeps: without a boundary every action stays; with one, only an
// action the boundary also allows on every resource (it limits the grant).
func boundaryKeeps(b *model.PolicyDocument, action string) bool {
	if b == nil {
		return true
	}
	keeps := false
	for _, s := range b.Statements() {
		if !slices.Contains(covered(s), action) || !everyResource(s) {
			continue
		}
		if s.Effect() == model.EffectDeny {
			return false
		}
		keeps = true
	}
	return keeps
}

type broadHit struct {
	location model.SourceLocation
	evidence []string
	// toEveryone: a grant to every principal (a resource or trust policy).
	toEveryone bool
	stmts      []broadStmt
}

// broadStmt is a statement of a broadHit: its policy, the sensitive
// actions it grants, and whether to every principal (else on every
// resource).
type broadStmt struct {
	doc        *model.PolicyDocument
	s          *model.Statement
	actions    []string
	toEveryone bool
}

// broadSet collects the broad grants per principal or resource.
type broadSet map[model.ID]*broadHit

func (b broadSet) add(target model.ID, doc *model.PolicyDocument, s *model.Statement, actions []string, what string) {
	h, ok := b[target]
	if !ok {
		h = &broadHit{location: *doc.Source()}
		b[target] = h
	}
	if what == "to every principal" {
		h.toEveryone = true
	}
	h.evidence = append(h.evidence, doc.ID()+" "+s.Label()+": "+strings.Join(actions, ", ")+" "+what)
	h.stmts = append(h.stmts, broadStmt{doc: doc, s: s, actions: actions, toEveryone: what == "to every principal"})
}

// attached: identity statements on every resource (that the boundary
// keeps), resource-policy statements to every principal.
func (b broadSet) attached(ap *model.AttachedPolicy, boundary *model.PolicyDocument) {
	for _, s := range ap.Doc.Statements() {
		if s.Effect() != model.EffectAllow || !onlyOrgConditions(s) {
			continue
		}
		acts := covered(s)
		switch {
		case ap.Doc.Kind() == model.PolicyIdentity && everyResource(s):
			acts = slices.DeleteFunc(acts, func(a string) bool { return !boundaryKeeps(boundary, a) })
			if len(acts) > 0 {
				b.add(ap.Target, ap.Doc, s, acts, "on every resource")
			}
		case ap.Doc.Kind() == model.PolicyResource && everyPrincipal(s) && len(acts) > 0:
			b.add(ap.Target, ap.Doc, s, acts, "to every principal")
		}
	}
}

// trust: a trust policy letting every principal assume the role.
func (b broadSet) trust(t *model.TrustRelationship) {
	if t.Policy() == nil {
		return
	}
	for _, s := range t.Policy().Statements() {
		if s.Effect() == model.EffectAllow && onlyOrgConditions(s) && everyPrincipal(s) && slices.Contains(covered(s), "sts:AssumeRole") {
			b.add(t.Role(), t.Policy(), s, []string{"sts:AssumeRole"}, "to every principal")
		}
	}
}

// broadGrants: identity statements granting a sensitive action on every
// resource (that the boundary keeps), and resource or trust policies
// granting one to every principal; both with no condition other than an
// organization or account scope. One finding per principal or resource.
func broadGrants(in *rules.Input) []hit {
	inv := in.Inventory
	boundaries := map[model.ID]*model.PolicyDocument{}
	for _, b := range inv.Boundaries {
		boundaries[b.Target] = b.Doc
	}
	set := broadSet{}
	for _, ap := range inv.Policies {
		set.attached(ap, boundaries[ap.Target])
	}
	for _, t := range inv.Trusts {
		set.trust(t)
	}
	names := map[model.ID]string{}
	for _, p := range inv.Principals {
		names[p.ID()] = p.Identity()
	}
	for _, r := range inv.Resources {
		names[r.ID()] = r.ARN()
	}
	ids := make([]model.ID, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	reach := reachedFrom(in)
	w := walksOf(in)
	out := make([]hit, 0, len(ids))
	for _, id := range ids {
		h := set[id]
		from := h.reachers(in, reach, id)
		base, ev := scoring.BaseHigh, "reachable_from: ["+strings.Join(from, ", ")+"]"
		if len(from) == 0 {
			base, ev = scoring.BaseMedium, "reachable_from: none"
		}
		bh := hit{base: base, resource: names[id], id: id, location: h.location, evidence: append(h.evidence, ev), where: broadWhere(names[id], h, from)}
		if n, ok := node(in, id); ok && len(from) > 0 && !h.toEveryone {
			weighHit(in, w, &bh, []graph.NodeID{n}, ImpactBroad, scoring.BaseHigh)
		}
		out = append(out, bh)
	}
	return out
}

// reachedFrom maps every node an entry point reaches (through every edge:
// RUNS_AS, IRSA, Pod Identity, CAN_ESCALATE, ASSUMES chains) to the
// entries that reach it, by canonical identity.
func reachedFrom(in *rules.Input) map[graph.NodeID][]string {
	out := map[graph.NodeID][]string{}
	entries := slices.Sorted(maps.Keys(in.Entries))
	for _, e := range entries {
		name := in.EntryNode(e).Identity
		for n := range paths.Reachable(in.Graph, e) {
			out[n] = append(out[n], name)
		}
	}
	return out
}

// reachers: the entries that can use the grant. An identity grant is used
// by its principal; a grant to every principal by any reached principal,
// and by the anonymous caller when it can really use it: when it has an
// edge to the resource (item 12: a bucket whose public policy
// RestrictPublicBuckets does not stop, jewel or not).
func (h *broadHit) reachers(in *rules.Input, reach map[graph.NodeID][]string, id model.ID) []string {
	var out []string
	add := func(names []string) {
		for _, n := range names {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	if !h.toEveryone {
		if n, ok := in.Graph.Lookup(id); ok {
			add(reach[n])
		}
	} else {
		for n, names := range reach {
			k := in.Graph.Node(n).Kind
			if k == model.KindIAMRole || k == model.KindIAMRoleAnyPermission || k == model.KindAnonymous && anonymousUses(in.Graph, n, id) {
				add(names)
			}
		}
	}
	slices.Sort(out)
	return out
}

// anonymousUses: the anonymous node has an edge to the resource.
func anonymousUses(g *graph.Graph, anonymous graph.NodeID, id model.ID) bool {
	to, ok := g.Lookup(id)
	return ok && slices.ContainsFunc(g.Out(anonymous), func(e graph.EdgeID) bool { return g.Edge(e).To == to })
}
