package model

import "strings"

// Unresolved source values (docs/DESIGN.md section 4.1).
//
// A value a collector could not resolve (e.g. "var.x" without a value in
// static HCL) is never turned into guessed text. Inside policy documents it
// is replaced by the placeholder ${darb:unresolved:<id>}, which the
// evaluator always treats as UNKNOWN, wherever it appears (Action, Resource,
// Principal, condition key or value) and whatever the policy Version. The
// "darb:" namespace cannot collide with AWS condition keys.
//
// Only the normalizer creates placeholders (normalize.Builder.Placeholder
// registers each one). Input text that contains the prefix is rejected as
// invalid input with its file:line, so a file cannot turn a definite answer
// into UNKNOWN by writing the reserved text (docs/DESIGN.md section 4.6).
const unresolvedPrefix = "${darb:unresolved:"

// UnresolvedPrefix is the reserved text every placeholder starts with.
const UnresolvedPrefix = unresolvedPrefix

// UnresolvedPlaceholder returns the placeholder for unresolved value id.
func UnresolvedPlaceholder(id string) string {
	return unresolvedPrefix + id + "}"
}

// ContainsUnresolved reports whether s contains an unresolved placeholder.
func ContainsUnresolved(s string) bool {
	return strings.Contains(s, unresolvedPrefix)
}

// CountUnresolved counts the placeholders in s.
func CountUnresolved(s string) int { return strings.Count(s, unresolvedPrefix) }

// UnresolvedIDs returns the ids of the placeholders in s, in order. An
// unterminated placeholder's id runs to the end of s.
func UnresolvedIDs(s string) []string {
	var out []string
	for {
		i := strings.Index(s, unresolvedPrefix)
		if i < 0 {
			return out
		}
		s = s[i+len(unresolvedPrefix):]
		j := strings.IndexByte(s, '}')
		if j < 0 {
			return append(out, s)
		}
		out = append(out, s[:j])
		s = s[j+1:]
	}
}

// SplitUnresolved returns the known pieces of s around its placeholders:
// "a${darb:unresolved:x}b" gives ["a", "b"]. A string without placeholders
// gives [s]. An unterminated placeholder runs to the end of s.
func SplitUnresolved(s string) []string {
	var out []string
	for {
		i := strings.Index(s, unresolvedPrefix)
		if i < 0 {
			return append(out, s)
		}
		out = append(out, s[:i])
		rest := s[i+len(unresolvedPrefix):]
		j := strings.IndexByte(rest, '}')
		if j < 0 {
			return append(out, "")
		}
		s = rest[j+1:]
	}
}

// AnyUnresolved reports whether any of ss contains an unresolved placeholder.
func AnyUnresolved(ss []string) bool {
	for _, s := range ss {
		if ContainsUnresolved(s) {
			return true
		}
	}
	return false
}

// DarbUnknown explains a placeholder darb itself creates (item 29): it
// stands for no value of the input, so no Terraform plan resolves it.
// decide says what does; ok is false for a placeholder of an input value
// (a Terraform variable or a value known only after apply).
func DarbUnknown(id string) (decide string, ok bool) {
	switch {
	case id == "object-key":
		return "the policy grants only some object keys of the bucket (a prefix or a pattern): decide whether those objects hold the data", true
	case id == "region" || id == "name":
		return "the attacker chooses the name and region of the compute it creates: decide whether the policy's resource pattern can match one", true
	case id == "bucket-region":
		return "the bucket's region is not in the input: state it in Terraform, or scan a snapshot of its account (s3:GetBucketLocation)", true
	case strings.HasPrefix(id, "oidc_issuer_of_cluster_"):
		return "the cluster's OIDC issuer is not in the input: set clusters[].oidc_issuer in darb.yaml", true
	}
	return "", false
}

// CredentialReportStep says how to learn a user's key state (item 29): it
// comes from the account, never from Terraform.
const CredentialReportStep = "collect the account's credential report (iam:GenerateCredentialReport and iam:GetCredentialReport; SecurityAudit grants both) and rescan"
