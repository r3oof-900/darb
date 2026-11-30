package schema

import "strings"

// Requirement lists the actions (the Put* of a rewrite) to remove from a
// principal on a resource; Unknown: the rewrite is undecided, resolve it
// first.
type Requirement struct {
	Remove  []string `json:"remove"`
	From    string   `json:"from"`
	On      string   `json:"on"`
	Unknown bool     `json:"unknown"`
}

// Text says the requirement in words: "only together with removing
// kms:PutKeyPolicy and kms:CreateGrant from <principal> on <resource>
// (unknown: resolve first)".
func (r Requirement) Text() string {
	s := "only together with removing " + joinAnd(r.Remove) + " from " + r.From + " on " + r.On
	if r.Unknown {
		s += " (unknown: resolve first)"
	}
	return s
}

func joinAnd(xs []string) string {
	if len(xs) < 2 {
		return strings.Join(xs, "")
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}
