package classify

import (
	"slices"
	"strings"
	"unicode"
)

// Known classes, heaviest first (SCORING.md §1.2): a tag value is mapped to
// the first whose words it holds (item 7). The real-account test showed the
// need: "Restricted-PII" was taken as a class of its own, the default
// weight (600), below "Confidential" (700).
type knownClass struct {
	class string
	words []string
}

func knownClasses() []knownClass {
	return []knownClass{
		{"secret", []string{"secret", "secrets", "credential", "credentials"}},
		{"pci", []string{"pci", "cardholder"}},
		{"phi", []string{"phi", "hipaa"}},
		{"pii", []string{"pii", "personal", "gdpr"}},
		{"confidential", []string{"confidential", "restricted"}},
		{"internal", []string{"internal"}},
		{"public", []string{"public"}},
	}
}

// minSubstring: a word at least this long may also match inside a token
// ("highlyconfidential"); a shorter one (pii, pci, phi, gdpr) only as a
// whole token, so "spiiral" is not pii.
const minSubstring = 6

// ClassOf maps a classification value to a known class by normalised
// containment: the value is split into lowercase tokens at every
// non-alphanumeric character and at camelCase boundaries ("RestrictedPII":
// restricted, pii); a class's word matches a whole token, or, when it is
// long enough, a part of one. The heaviest matching class wins. ok is false
// when the value holds no known word.
func ClassOf(value string) (class string, ok bool) {
	tokens := tokensOf(value)
	for _, k := range knownClasses() {
		for _, w := range k.words {
			if slices.ContainsFunc(tokens, func(t string) bool { return t == w || len(w) >= minSubstring && strings.Contains(t, w) }) {
				return k.class, true
			}
		}
	}
	return "", false
}

// tokensOf splits a value into lowercase words.
func tokensOf(value string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(value)
	for i, r := range rs {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
			continue
		case i > 0 && unicode.IsUpper(r) && len(cur) > 0 && (unicode.IsLower(rs[i-1]) || i+1 < len(rs) && unicode.IsLower(rs[i+1])):
			flush() // "restrictedPII", "PIIData"
		}
		cur = append(cur, r)
	}
	flush()
	return out
}

// tagClass: the class a classification tag's value gives, and whether it
// classifies: the value, or the class it maps to, is listed in tag_values
// (each listed value mapped the same way). A listed value that maps to no
// known class is a class of its own (the "tagged sensitive" weight).
func tagClass(value string, tagValues []string) (string, bool) {
	class, known := ClassOf(value)
	listed := slices.ContainsFunc(tagValues, func(v string) bool {
		if strings.EqualFold(v, value) {
			return true
		}
		c, ok := ClassOf(v)
		return known && ok && c == class
	})
	switch {
	case !listed:
		return "", false
	case known:
		return class, true
	}
	return strings.ToLower(value), true
}
