package access

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/model"
)

// S3's "public" (S3 User Guide › Blocking public access to your Amazon S3
// storage › The meaning of "public"), item 12. "When evaluating a bucket
// policy, Amazon S3 begins by assuming that the policy is public": a policy
// is non-public only when each of its Allow statements grants access only
// to fixed values (no wildcard, no policy variable) of a principal or of
// one of the keys below. RestrictPublicBuckets applies only to a public
// policy, and DARB-POST-010 counts a bucket whose policy is public.

// fixedKeys are the condition keys whose fixed values make a statement
// non-public (lower case). The principal keys stand for "an AWS principal,
// user, role, or service principal (e.g. aws:PrincipalOrgID)".
func fixedKeys() []string {
	return []string{
		"aws:principalarn", "aws:principalaccount", "aws:principalorgid",
		"aws:sourceip", "aws:sourcearn", "aws:sourcevpc", "aws:sourcevpce",
		"aws:sourceowner", "aws:sourceaccount", "aws:userid",
		"s3:dataaccesspointarn", "s3:dataaccesspointaccount",
	}
}

// fixingOperators narrow a key to its values. A negated operator
// (StringNotEquals, NotIpAddress) or IfExists (true when the key is absent,
// as for the anonymous caller) does not.
func fixingOperators() []string {
	return []string{"stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike", "ipaddress"}
}

// PublicPolicy is True when an Allow statement of doc is public, False
// when none is, Unknown when one depends on a value the input does not
// resolve. A nil policy is not public.
func PublicPolicy(doc *model.PolicyDocument) model.Tri {
	if doc == nil {
		return model.False
	}
	out := model.False
	for _, s := range doc.Statements() {
		switch PublicStatement(s) {
		case model.True:
			return model.True
		case model.Unknown:
			out = model.Unknown
		case model.False:
		}
	}
	return out
}

// PublicStatement applies S3's definition to one statement: a Deny is
// never public; an Allow is public unless its principal is fixed or one
// condition fixes one of the keys above.
func PublicStatement(s *model.Statement) model.Tri {
	if s.Effect() != model.EffectAllow {
		return model.False
	}
	principal := fixedPrincipal(s)
	if principal == model.True {
		return model.False
	}
	out := model.True
	for _, c := range s.Conditions() {
		switch fixes(&c) {
		case model.True:
			return model.False
		case model.Unknown:
			out = model.Unknown
		case model.False:
		}
	}
	if principal == model.Unknown {
		out = model.Unknown
	}
	return out
}

// fixedPrincipal: True when Principal names only fixed principals (no
// wildcard), False for "*", a wildcard or NotPrincipal, Unknown when a name
// is unresolved.
func fixedPrincipal(s *model.Statement) model.Tri {
	spec, negated := s.Principal()
	if spec == nil || negated || spec.Wildcard() {
		return model.False
	}
	out := model.True
	for _, r := range spec.Refs() {
		switch {
		case model.ContainsUnresolved(r.Value):
			out = model.Unknown
		case !fixed(r.Value):
			return model.False
		}
	}
	return out
}

// fixes: True when c limits one of fixedKeys to fixed values.
func fixes(c *model.Condition) model.Tri {
	op := strings.ToLower(c.Operator())
	op = strings.TrimPrefix(strings.TrimPrefix(op, "forallvalues:"), "foranyvalue:")
	key := strings.ToLower(c.Key())
	if !slices.Contains(fixingOperators(), op) || !slices.Contains(fixedKeys(), key) {
		return model.False
	}
	values := c.Values()
	if len(values) == 0 {
		return model.False
	}
	out := model.True
	for _, v := range values {
		switch {
		case model.ContainsUnresolved(v):
			out = model.Unknown
		case !fixedValue(key, v):
			return model.False
		}
	}
	return out
}

// fixedValue: no wildcard and no policy variable; an access point ARN may
// have a wildcard name when its account is fixed; an IP range is public
// when broader than /8 (IPv4) or /32 (IPv6) ("excluding RFC1918 private
// ranges").
func fixedValue(key, v string) bool {
	switch key {
	case "s3:dataaccesspointarn":
		head, name, ok := strings.Cut(v, ":accesspoint/")
		return ok && fixed(head) && !strings.Contains(name, "${") && !strings.Contains(name, "/")
	case "aws:sourceip":
		return narrow(v)
	}
	return fixed(v)
}

func fixed(v string) bool { return !strings.ContainsAny(v, "*?") && !strings.Contains(v, "${") }

func narrow(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		a, aerr := netip.ParseAddr(cidr)
		return aerr == nil && a.IsValid()
	}
	// The RFC 1918 ranges are /8, /12 and /16: never broader than /8.
	if p.Addr().Is4() {
		return p.Bits() >= 8
	}
	return p.Bits() >= 32
}
