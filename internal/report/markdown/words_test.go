package markdown

import (
	"bytes"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

// detailed: findings with every detail line (a fix to verify, a resolve
// step, an unconfirmed status, a verified fix with a change by hand).
func detailed() *schema.Report {
	r := twoFindings()
	r.Findings[0].Status = "unconfirmed"
	r.Findings[0].CutCost = 5
	r.Findings[0].Fix = []schema.FixStep{
		{Edge: "RUNS_AS[k8s-token] k8s:prod/payments/Deployment/api -> k8s:prod/payments/ServiceAccount/api", Side: "workload", Kind: "revoke", Policy: "k8s:prod/payments/Deployment/api", Cost: 5},
		{Kind: "resolve", Policy: "aws_iam_role_policy.read[*]", Resolve: "--plan"},
	}
	p := r.Findings[0]
	p.Fingerprint, p.Status = "f3", "confirmed"
	p.Remediation = &schema.Remediation{Fixes: []schema.Fix{{Strategy: "root-cause", VerifiedInMemory: true, VerifiedOnFiles: true, Changes: []schema.Change{
		{Kind: "narrow", Side: "identity", Edge: "CAN_READ a -> b", TODO: "set the bucket name"},
		{Kind: "revoke", Side: "resource", Edge: "CAN_READ c -> d"},
	}}}}
	r.Findings = append(r.Findings, p)
	return r
}

// The Arabic report's details are Arabic: no English label is left.
func TestArabicDetailsHaveNoEnglishLabel(t *testing.T) {
	var a, e bytes.Buffer
	if err := (Reporter{Lang: "ar"}).Write(&a, detailed()); err != nil {
		t.Fatal(err)
	}
	if err := (Reporter{}).Write(&e, detailed()); err != nil {
		t.Fatal(err)
	}
	for _, en := range []string{"Recommended fix", "not verified", "verified in memory", "the grant in", "side, cost", "by hand", "the identity side", "first:", "fingerprint", "unconfirmed", "**CRITICAL", "| HIGH", "root-cause", "revoke", "narrow", "resolve "} {
		if strings.Contains(a.String(), en) {
			t.Errorf("English %q in the Arabic report", en)
		}
	}
	// English says what it said before.
	for _, want := range []string{"Recommended fix (cost 5, not verified;", "- revoke the grant in `k8s:prod/payments/Deployment/api` (workload side, cost 5)", "- resolve `aws_iam_role_policy.read[*]` first: `--plan`", "Recommended fix (root-cause, verified in memory and on the patched files):", "- narrow the identity side of `CAN_READ a -> b`, by hand: set the bucket name", "<sub>fingerprint `f1`</sub>", "**CRITICAL 729**", " · unconfirmed"} {
		if !strings.Contains(e.String(), want) {
			t.Errorf("no %q in the English report", want)
		}
	}
}

// In the Arabic report, every "a → b" is one left-to-right isolate (U+2066
// … U+2069): GitHub draws it in the arrow's order inside dir="rtl". The
// English report has none.
func TestArabicArrowsAreIsolated(t *testing.T) {
	var a, e bytes.Buffer
	if err := (Reporter{Lang: "ar"}).Write(&a, detailed()); err != nil {
		t.Fatal(err)
	}
	if err := (Reporter{}).Write(&e, detailed()); err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, l := range strings.Split(a.String(), "\n") {
		for _, part := range strings.Split(l, "|") {
			if !strings.Contains(part, "` → `") {
				continue
			}
			lines++
			s := strings.TrimSpace(part)
			if !strings.HasPrefix(s, "\u2066`") || !strings.HasSuffix(s, "`\u2069") {
				t.Errorf("an arrow outside an isolate: %q", s)
			}
		}
	}
	if lines < 2 {
		t.Errorf("%d arrows: the table and the details should both have one", lines)
	}
	if strings.ContainsAny(e.String(), "\u2066\u2069") {
		t.Error("isolates in the English report")
	}
}

// Account IDs are masked in Markdown, in both languages.
func TestAccountIDsAreMasked(t *testing.T) {
	for _, lang := range []string{"en", "ar"} {
		var b bytes.Buffer
		if err := (Reporter{Lang: lang}).Write(&b, twoFindings()); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "111122223333") || !strings.Contains(b.String(), "arn:aws:iam::XXXX…3333:role/app") {
			t.Errorf("%s: the account ID is not masked:\n%s", lang, b.String())
		}
	}
}
