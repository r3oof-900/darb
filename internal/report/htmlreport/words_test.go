package htmlreport

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// shownText: what a reader sees of the page's own words: no style, script,
// code (names and values), title or attribute.
var hidden = regexp.MustCompile(`(?s)<style>.*?</style>|<script.*?</script>|<code[^>]*>.*?</code>|<pre.*?</pre>|<title>.*?</title>|<[^>]*>`)

// Every detail label of the Arabic report is Arabic: no English label
// (one that has an Arabic word) is left in what a reader sees, on a
// report with every detail (fixes, alternatives, triage, an explanation).
func TestArabicReportHasNoEnglishLabel(t *testing.T) {
	var a bytes.Buffer
	if err := (Reporter{Lang: "ar"}).Write(&a, hostileReport()); err != nil {
		t.Fatal(err)
	}
	seen := hidden.ReplaceAllString(a.String(), " ")
	data, err := json.Marshal(hostileReport())
	if err != nil {
		t.Fatal(err)
	}
	for k, en := range labels["en"] {
		// a word of the report's own values (never translated) is no sign
		if labels["ar"][k] == en || len(en) < 5 || bytes.Contains(data, []byte(en)) {
			continue
		}
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(en) + `\b`).MatchString(seen) {
			t.Errorf("%s: English %q in the Arabic report", k, en)
		}
	}
	for _, en := range []string{"verified in memory", "the grant in", "No fix within", "How this fix", "AI-generated", "workload side", "UNCONFIRMED", "HIGH", "collected;"} {
		if strings.Contains(seen, en) {
			t.Errorf("English %q in the Arabic report", en)
		}
	}
	for k := range labels["en"] {
		if labels["ar"][k] == "" {
			t.Errorf("%s: no Arabic", k)
		}
	}
}

// The English report says what it said before the labels: a few lines.
func TestEnglishLabelsAreUnchanged(t *testing.T) {
	var e bytes.Buffer
	if err := (Reporter{}).Write(&e, hostileReport()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"How this fix was chosen", "(identity side, narrow, cost 1)", "verified in memory", "Fingerprint", "Also fixes:"} {
		if !strings.Contains(e.String(), want) {
			t.Errorf("no %q in the English report", want)
		}
	}
}

// Account IDs are masked everywhere a reader sees them, the report's
// embedded data and search text included.
func TestAccountIDsAreMasked(t *testing.T) {
	r := pathAndPosture()
	for _, lang := range []string{"en", "ar"} {
		var b bytes.Buffer
		if err := (Reporter{Lang: lang}).Write(&b, r); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "111122223333") || !strings.Contains(b.String(), "XXXX…3333") {
			t.Errorf("%s: the account ID is not masked", lang)
		}
	}
	if !strings.Contains(r.Findings[1].Resource, "111122223333") {
		t.Error("the report given was changed")
	}
}
