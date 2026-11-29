package classify

import "testing"

// Item 7: tag values map to known classes by normalised containment; the
// heaviest wins; short words match whole tokens only.
func TestClassOf(t *testing.T) {
	for value, want := range map[string]string{
		"pii": "pii", "PII": "pii", "Restricted-PII": "pii", "RestrictedPII": "pii", "PIIData": "pii", "customer_pii": "pii",
		"Confidential": "confidential", "highly-confidential": "confidential", "HighlyConfidential": "confidential",
		"Restricted": "confidential", "Confidential-PII": "pii", "PCI-DSS": "pci", "cardholder-data": "pci",
		"PHI": "phi", "HIPAA": "phi", "Secret": "secret", "credentials": "secret", "Internal": "internal",
		"internal-only": "internal", "Public": "public", "GDPR personal data": "pii",
		"spiiral": "", "gold": "", "": "", "pci2": "",
		// Review of #16: containment only raises. public and internal are
		// whole values only; a negation before a heavier class keeps it.
		"NonPublic": "", "Not-Public": "", "non-public": "", "Public-Assets": "", "PublicBucket": "", "public data": "public",
		"Non-Internal": "", "InternalTools": "", "Non-PII": "pii", "NotConfidential": "confidential", "Unrestricted": "confidential",
	} {
		got, ok := ClassOf(value)
		if got != want || ok != (want != "") {
			t.Errorf("ClassOf(%q) = %q, %t; want %q", value, got, ok, want)
		}
	}
}

// tag_values stays the list of values that classify; a listed value is
// mapped the same way; a listed unknown value is a class of its own.
func TestTagClass(t *testing.T) {
	for _, c := range []struct {
		value  string
		listed []string
		want   string
		ok     bool
	}{
		{"Restricted-PII", []string{"pii", "pci"}, "pii", true},
		{"Restricted-PII", []string{"Restricted-PII"}, "pii", true},
		{"Confidential", []string{"pii", "pci"}, "", false},
		{"Gold", []string{"gold"}, "gold", true},
		{"Gold", []string{"pii"}, "", false},
	} {
		got, ok := tagClass(c.value, c.listed)
		if got != c.want || ok != c.ok {
			t.Errorf("tagClass(%q, %v) = %q, %t; want %q, %t", c.value, c.listed, got, ok, c.want, c.ok)
		}
	}
}
