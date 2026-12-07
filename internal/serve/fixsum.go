package serve

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/pkg/schema"
)

// fixSummary is what the paths' cheapest fixes do together (the summary of
// GET /api/v1/fixes). A change (narrow, revoke) closes the paths whose fix
// it is part of; a decision (a resolve step: an unknown to decide, no
// permission changed) closes nothing: decided intended, the path goes;
// decided not, the path is confirmed and needs a change. So a path whose
// fix holds a decision is decided, never counted closed.
type fixSummary struct {
	// Paths: the attack paths.
	Paths int `json:"paths"`
	// Changes: the distinct changes (a change in several paths' fixes
	// counts once); Cost: theirs, each counted once.
	Changes int   `json:"changes"`
	Cost    int64 `json:"cost"`
	// Closed: the paths whose fix is changes only.
	Closed int `json:"closed"`
	// Decisions: the distinct decisions; Decided: the paths whose fix holds
	// one (a change of theirs counts in Changes).
	Decisions int `json:"decisions"`
	Decided   int `json:"decided"`
	// NoFix: the paths with no fix within the constraints.
	NoFix int `json:"no_fix"`
}

// isDecision: a resolve step (it decides an unknown; it changes nothing).
func isDecision(s *schema.FixStep) bool {
	return s.Kind == "resolve"
}

// changeKey: one change, whichever paths' fixes it is in (as the page
// keys it).
func changeKey(s *schema.FixStep) string {
	return strings.Join([]string{s.Edge, s.Side, s.Kind, s.Policy}, "\x00")
}

func summarizeFixes(ps []schema.Finding) fixSummary {
	sum := fixSummary{Paths: len(ps)}
	var changes, decisions []string
	for i := range ps {
		f := &ps[i]
		if f.NoFix || len(f.Fix) == 0 {
			sum.NoFix++
			continue
		}
		decided := false
		for k := range f.Fix {
			s := &f.Fix[k]
			key := changeKey(s)
			if isDecision(s) {
				decided = true
				if !slices.Contains(decisions, key) {
					decisions = append(decisions, key)
				}
				continue
			}
			if !slices.Contains(changes, key) {
				changes = append(changes, key)
				sum.Cost += s.Cost
			}
		}
		if decided {
			sum.Decided++
		} else {
			sum.Closed++
		}
	}
	sum.Changes, sum.Decisions = len(changes), len(decisions)
	return sum
}
