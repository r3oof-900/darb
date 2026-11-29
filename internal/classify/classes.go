package classify

import (
	"slices"
	"strings"
	"unicode"
)

// Known classes (SCORING.md §1.2, item 7). The real-account test showed the
// need: "Restricted-PII" was taken as a class of its own, the default weight
// (600), below "Confidential" (700).
//
// Containment only raises a classification, never lowers it (review of
// #16). The heavier classes, heaviest first, match by containment: a value
// holding one of their words is that class, a negation before it included
// (Non-PII is pii: of unclassified and the class, the heavier is kept). The
// classes no heavier than unclassified (internal 400, public 100) match only
// a whole value from a short list, so no compound or negation (NonPublic,
// Not-Public, Public-Assets) can lower a store below unclassified.
type knownClass struct {
	class string
	words []string
}

func raisingClasses() []knownClass {
	return []knownClass{
		{"secret", []string{"secret", "secrets", "credential", "credentials"}},
		{"pci", []string{"pci", "cardholder"}},
		{"phi", []string{"phi", "hipaa"}},
		{"pii", []string{"pii", "personal", "gdpr"}},
		{"confidential", []string{"confidential", "restricted"}},
	}
}

// exactClasses: the whole values (tokens joined by one space) that are a
// class no heavier than unclassified.
func exactClasses() map[string]string {
	return map[string]string{
		"internal": "internal", "internal only": "internal", "internal use": "internal",
		"public": "public", "public data": "public",
	}
}

// minSubstring: a word at least this long may also match inside a token
// ("highlyconfidential"); a shorter one (pii, pci, phi, gdpr) only as a
// whole token, so "spiiral" is not pii.
const minSubstring = 6

// ClassOf maps a classification value to a known class: the value is split
// into lowercase tokens at every non-alphanumeric character and at camelCase
// boundaries ("RestrictedPII": restricted, pii). A heavier class's word
// matches a whole token, or, when it is long enough, a part of one; the
// heaviest wins. Otherwise the whole value may be one of exactClasses. ok
// is false when neither holds: the value is no known class.
func ClassOf(value string) (class string, ok bool) {
	tokens := tokensOf(value)
	for _, k := range raisingClasses() {
		for _, w := range k.words {
			if slices.ContainsFunc(tokens, func(t string) bool { return t == w || len(w) >= minSubstring && strings.Contains(t, w) }) {
				return k.class, true
			}
		}
	}
	class, ok = exactClasses()[strings.Join(tokens, " ")]
	return class, ok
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
