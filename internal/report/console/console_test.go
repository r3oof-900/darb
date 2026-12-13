package console

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

// 10.4: the gaps table lists the first 20 gaps, and says how many more
// there are; --verbose lists every one.
func TestGapsTableAndVerbose(t *testing.T) {
	r := &schema.Report{}
	r.Coverage.Collected = 1
	for i := range 25 {
		r.Coverage.Gaps = append(r.Coverage.Gaps, schema.Gap{Kind: "access_denied", Source: "aws-live", Account: "111122223333", API: fmt.Sprintf("iam:Api%02d", i), Detail: "AccessDenied"})
	}
	write := func(verbose bool) string {
		t.Helper()
		var b bytes.Buffer
		if err := (Reporter{Verbose: verbose}).Write(&b, r); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	short, long := write(false), write(true)
	if !strings.Contains(short, "COVERAGE GAPS (25)") || !strings.Contains(short, "KIND") {
		t.Fatalf("no gaps table:\n%s", short)
	}
	if strings.Count(short, "iam:Api") != 20 || !strings.Contains(short, "… 5 more (--verbose lists them all") {
		t.Errorf("default: %d gaps listed\n%s", strings.Count(short, "iam:Api"), short)
	}
	if strings.Count(long, "iam:Api") != 25 || strings.Contains(long, "more (--verbose") {
		t.Errorf("--verbose: %d gaps listed", strings.Count(long, "iam:Api"))
	}
}

// 10.4: a finding shows its first 3 evidence lines and how many more there
// are; --verbose shows every one.
func TestEvidenceIsShortUnlessVerbose(t *testing.T) {
	r := &schema.Report{Summary: schema.Summary{Findings: 1, BySeverity: map[string]int{"high": 1}}}
	r.Coverage.Collected = 1
	f := schema.Finding{Rule: "DARB-POST-008", Title: "t", Severity: "high", Score: 600, Status: "confirmed", Resource: "arn:aws:iam::111122223333:role/app", Fingerprint: "f1"}
	for i := range 7 {
		f.Evidence = append(f.Evidence, fmt.Sprintf("statement %d grants kms:Decrypt", i))
	}
	r.Findings = []schema.Finding{f}
	write := func(verbose bool) string {
		t.Helper()
		var b bytes.Buffer
		if err := (Reporter{Verbose: verbose}).Write(&b, r); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	short, long := write(false), write(true)
	if strings.Count(short, "evidence: ") != 3 || !strings.Contains(short, "… 4 more evidence lines (--verbose") {
		t.Errorf("default:\n%s", short)
	}
	if strings.Count(long, "evidence: ") != 7 || strings.Contains(long, "more evidence lines") {
		t.Errorf("--verbose:\n%s", long)
	}
}
