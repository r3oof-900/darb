package app

import (
	"bytes"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

// The reports people read and share (HTML, Markdown) mask account IDs; the
// documents tools read (JSON, SARIF, JUnit) and the console keep them
// whole: their formats never change.
func TestOnlySharedReportsMaskAccountIDs(t *testing.T) {
	t.Parallel()
	const id = "111122223333"
	r := &schema.Report{
		Schema:  schema.Version,
		Summary: schema.Summary{Findings: 1, BySeverity: map[string]int{"high": 1}},
		Findings: []schema.Finding{{
			Rule: "DARB-POST-008", Kind: "posture", Title: "Sensitive action granted on every resource", Severity: "high", Score: 600,
			Status: "confirmed", Resource: "arn:aws:iam::" + id + ":role/app", Fingerprint: "f1",
		}},
	}
	for format, masked := range map[string]bool{"html": true, "markdown": true, "json": false, "sarif": false, "junit": false, "console": false} {
		var out bytes.Buffer
		if err := Write(&out, format, r); err != nil {
			t.Fatal(err)
		}
		full, mask := strings.Contains(out.String(), id), strings.Contains(out.String(), "XXXX…3333")
		if masked && (full || !mask) || !masked && (!full || mask) {
			t.Errorf("%s: account ID whole %v, masked %v; want masked %v", format, full, mask, masked)
		}
	}
}
