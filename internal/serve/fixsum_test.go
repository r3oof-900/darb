package serve

import (
	"encoding/json"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

// A decision closes nothing: the summary counts a path closed by a change
// apart from a path decided by a decision. A path whose fix holds a change
// and a decision is decided (its change still counts once among the
// changes), and a path with no fix is neither.
func TestFixesSummaryCountsDecisionsApart(t *testing.T) {
	change := schema.FixStep{Edge: "CAN_READ a -> b", Side: "identity", Kind: "narrow", Policy: "p1", Cost: 2}
	decide := func(q string) schema.FixStep {
		return schema.FixStep{Edge: "ASSUMES " + q, Side: "trust", Kind: "resolve", Policy: q, Resolve: "decide " + q}
	}
	path := func(fp string, steps ...schema.FixStep) schema.Finding {
		f := pathFinding(fp, "high", 450, hop("CAN_READ", "a", "aws:iam:role", "b", "aws:s3:bucket"))
		f.Fix, f.NoFix = steps, len(steps) == 0
		return f
	}
	rep := testReport()
	rep.Findings = []schema.Finding{
		path("fp-change", change),
		path("fp-decision", decide("q1")),
		path("fp-both", decide("q2"), change),
		path("fp-none"),
	}
	_, get := reportFixture(t, rep)
	_, body := get("/api/v1/fixes")
	var got fixesBody
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	want := fixSummary{Paths: 4, Changes: 1, Cost: 2, Closed: 1, Decisions: 2, Decided: 2, NoFix: 1}
	if got.Summary != want {
		t.Errorf("summary %+v, want %+v", got.Summary, want)
	}
}
