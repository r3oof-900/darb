package markdown

import (
	"bytes"
	"strings"
	"testing"
	"unicode"

	"github.com/r3oof-900/darb/pkg/schema"
)

// A path finding and a posture finding, with English titles.
func twoFindings() *schema.Report {
	return &schema.Report{
		Summary:  schema.Summary{Findings: 2, BySeverity: map[string]int{"critical": 1, "high": 1}},
		Coverage: schema.Coverage{Collected: 1, Gaps: []schema.Gap{{Kind: "access_denied", Source: "aws-live", API: "kms:ListKeys", Detail: "AccessDenied"}}},
		Findings: []schema.Finding{
			{Rule: "DARB-PATH-001", Title: "A workload can read crown-jewel data", Severity: "critical", Score: 729, Status: "confirmed", Entry: "k8s:prod/payments/Deployment/api", Jewel: "arn:aws:s3:::pii", Path: []string{"RUNS_AS sa", "CAN_READ arn:aws:s3:::pii"}, Fingerprint: "f1"},
			{Rule: "DARB-POST-008", Title: "Sensitive action granted on every resource", Severity: "high", Score: 600, Status: "confirmed", Resource: "arn:aws:iam::111122223333:role/app", Fingerprint: "f2"},
		},
	}
}

func hasArabic(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Arabic, r) {
			return true
		}
	}
	return false
}

// 10.3: --lang ar is right to left, with the catalog's Arabic titles in
// place of the English ones; --lang en holds no Arabic.
func TestArabicReport(t *testing.T) {
	titles := map[string]string{"DARB-PATH-001": "حمل عمل يقرأ بيانات حساسة", "DARB-POST-008": "إجراء حساس على كل الموارد"}
	var ar, en bytes.Buffer
	if err := (Reporter{Lang: "ar", Titles: titles}).Write(&ar, twoFindings()); err != nil {
		t.Fatal(err)
	}
	if err := (Reporter{}).Write(&en, twoFindings()); err != nil {
		t.Fatal(err)
	}
	a := ar.String()
	if !strings.HasPrefix(a, "<div dir=\"rtl\">") || !strings.HasSuffix(strings.TrimSpace(a), "</div>") {
		t.Errorf("not wrapped right to left:\n%.200s", a)
	}
	for _, title := range titles {
		if !strings.Contains(a, title) {
			t.Errorf("no %q", title)
		}
	}
	if strings.Contains(a, "A workload can read crown-jewel data") || !strings.Contains(a, "حرجة") {
		t.Error("an English title or severity in the Arabic report")
	}
	// Rule codes, ARNs and names stay as they are, the account ID masked.
	for _, keep := range []string{"DARB-PATH-001", "arn:aws:s3:::pii", "arn:aws:iam::XXXX…3333:role/app"} {
		if !strings.Contains(a, keep) {
			t.Errorf("%s changed in Arabic", keep)
		}
	}
	if hasArabic(en.String()) || strings.Contains(en.String(), `dir="rtl"`) {
		t.Error("Arabic in the English report")
	}
}

// 10.3: the findings table and the fixes table come before the details.
func TestTablesBeforeDetails(t *testing.T) {
	var b bytes.Buffer
	if err := (Reporter{}).Write(&b, twoFindings()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	table := strings.Index(out, "|---|---|---|---|---|---|")
	detail := strings.Index(out, "### Details")
	if table < 0 || detail < 0 || table > detail {
		t.Fatalf("table at %d, details at %d:\n%s", table, detail, out)
	}
	if !strings.Contains(out[:table], words["en"]["summary"]) {
		t.Error("no summary before the findings table")
	}
	// Summary, findings, fixes, gaps, then the details (10.3).
	at := 0
	for _, h := range []string{words["en"]["summary"], words["en"]["table"], words["en"]["gaps"], "### Details"} {
		i := strings.Index(out[at:], h)
		if i < 0 {
			t.Fatalf("%q missing or out of order:\n%s", h, out)
		}
		at += i + len(h)
	}
}
