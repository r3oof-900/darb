package htmlreport

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/r3oof-900/darb/pkg/schema"
)

func pathAndPosture() *schema.Report {
	return &schema.Report{
		Schema: "darb-report/v1", GeneratedAt: "2026-12-12T00:00:00Z",
		Tool:     schema.Tool{Name: "darb", Version: "test", RuleCatalog: "2.3.0"},
		Summary:  schema.Summary{Findings: 2, BySeverity: map[string]int{"critical": 1, "high": 1}},
		Coverage: schema.Coverage{Collected: 1},
		Findings: []schema.Finding{
			{Rule: "DARB-PATH-001", Title: "A workload can read crown-jewel data", Severity: "critical", Score: 729, Status: "confirmed", Entry: "k8s:prod/payments/Deployment/api", Jewel: "arn:aws:s3:::pii", Path: []string{"RUNS_AS sa", "CAN_READ arn:aws:s3:::pii"}, Fingerprint: "f1"},
			{Rule: "DARB-POST-008", Title: "Sensitive action granted on every resource", Severity: "high", Score: 600, Status: "confirmed", Resource: "arn:aws:iam::111122223333:role/app", Fingerprint: "f2"},
		},
	}
}

func arabicIn(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Arabic, r) {
			return true
		}
	}
	return false
}

var h3 = regexp.MustCompile(`(?s)<h3[^>]*>(.*?)</h3>`)

// 10.3: --lang ar sets the document right to left, and each finding's
// heading carries the catalog's Arabic title; English is left to right
// with no Arabic in it.
func TestArabicReportIsRightToLeft(t *testing.T) {
	ar := map[string]string{"DARB-PATH-001": "حمل عمل يقرأ بيانات حساسة", "DARB-POST-008": "إجراء حساس على كل الموارد"}
	var a, e bytes.Buffer
	if err := (Reporter{Lang: "ar", Titles: ar}).Write(&a, pathAndPosture()); err != nil {
		t.Fatal(err)
	}
	if err := (Reporter{}).Write(&e, pathAndPosture()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.String(), `<html lang="ar" dir="rtl">`) {
		t.Error("the Arabic report is not lang=ar dir=rtl")
	}
	heads := strings.Join(func() []string {
		var out []string
		for _, m := range h3.FindAllStringSubmatch(a.String(), -1) {
			out = append(out, m[1])
		}
		return out
	}(), "\n")
	for id, title := range ar {
		if !strings.Contains(heads, title) {
			t.Errorf("%s: no Arabic title in the headings:\n%s", id, heads)
		}
	}
	if strings.Contains(heads, "A workload can read crown-jewel data") {
		t.Error("an English title in the Arabic headings")
	}
	if !strings.Contains(e.String(), `<html lang="en" dir="ltr">`) {
		t.Error("the English report is not lang=en dir=ltr")
	}
	// The English page holds no Arabic outside the embedded font list and data.
	page := e.String()
	if i := strings.Index(page, `<script type="application/json" id="darb-report">`); i > 0 {
		page = page[:i]
	}
	if arabicIn(page) {
		t.Error("Arabic in the English report")
	}
}

// 10.3: the sections in order (executive summary on the first page, the
// findings table, the findings, coverage, the rules appendix), and the
// print layout: A4, page numbers, breaks between the sections.
func TestReportSectionsAndPrintLayout(t *testing.T) {
	var b bytes.Buffer
	if err := (Reporter{}).Write(&b, pathAndPosture()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	at := 0
	for _, id := range []string{`id="summary" class="first-page"`, `id="table"`, `id="attack-paths" class="break"`, `id="misconfigurations" class="break"`, `id="coverage" class="break"`, `id="rules" class="break"`} {
		i := strings.Index(out[at:], id)
		if i < 0 {
			t.Fatalf("%s missing or out of order", id)
		}
		at += i
	}
	for _, css := range []string{"@page{size:A4", "counter(page)", "counter(pages)", "@media print{"} {
		if !strings.Contains(out, css) {
			t.Errorf("no %q in the page's style", css)
		}
	}
}

// arrowOutsideRoute: an "a → b" whose names are not inside one left-to-right
// span: in a right-to-left page it would be drawn "b ← a" reversed.
var arrowOutsideRoute = regexp.MustCompile(`</code>\s*→\s*<code>[^<]*</code>(?:</span>)?`)

// Every "entry → jewel" of the Arabic report stays left to right, as the
// panel draws a path (each name and the arrow in one isolated span).
func TestArabicRoutesStayLeftToRight(t *testing.T) {
	var a bytes.Buffer
	if err := (Reporter{Lang: "ar"}).Write(&a, pathAndPosture()); err != nil {
		t.Fatal(err)
	}
	out := a.String()
	all := arrowOutsideRoute.FindAllString(out, -1)
	if len(all) == 0 {
		t.Fatal("no entry → jewel in the report: the fixture changed")
	}
	for _, m := range all {
		if !strings.HasSuffix(m, "</span>") {
			t.Errorf("an arrow outside a route span: %q", m)
		}
	}
	if !strings.Contains(out, ".route{direction:ltr") && !strings.Contains(out, ",.route{direction:ltr") {
		t.Error("the stylesheet does not keep .route left to right")
	}
}

// A patch (a unified diff) reads left to right in the Arabic report too: in
// a right-to-left block its lines were drawn mirrored ("a/role.tf ---").
func TestArabicPatchStaysLeftToRight(t *testing.T) {
	var a bytes.Buffer
	if err := (Reporter{Lang: "ar"}).Write(&a, hostileReport()); err != nil {
		t.Fatal(err)
	}
	out := a.String()
	if !strings.Contains(out, `<pre class="diff">`) {
		t.Fatal("no patch in the report: the fixture changed")
	}
	if !regexp.MustCompile(`(^|[,}\n])code,pre,[^{]*\{direction:ltr;unicode-bidi:isolate\}`).MatchString(out) || !strings.Contains(out, "pre{text-align:left}") {
		t.Error("the stylesheet does not keep pre left to right")
	}
}
