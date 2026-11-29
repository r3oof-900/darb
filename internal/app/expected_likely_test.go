package app

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/r3oof-900/darb/internal/rules"
)

// expectedLikely is a likely-intended pair (item 9): the principal a bucket
// policy names exactly, the bucket, and the workloads whose declaration
// would confirm it.
type expectedLikely struct {
	Principal string   `json:"principal"`
	Resource  string   `json:"resource"`
	Declare   []string `json:"declare"`
	Cut       bool     `json:"cut"`
}

// compareLikely: a path finding's likely-intended pairs are those stated,
// none when none are; and its cut never leaves a path (item 32).
func compareLikely(e *expectedFinding, a *rules.Finding) []string {
	if a.Kind != rules.KindPath {
		return nil
	}
	if a.CutIncomplete {
		return []string{"the cut leaves a path (cut_incomplete): a darb bug"}
	}
	got := []expectedLikely{}
	for _, li := range a.LikelyIntended {
		got = append(got, expectedLikely{Principal: li.Principal, Resource: li.Resource, Declare: li.Declare, Cut: li.Cut})
	}
	w, _ := json.Marshal(append([]expectedLikely{}, e.LikelyIntended...))
	g, _ := json.Marshal(got)
	if !bytes.Equal(w, g) {
		return []string{fmt.Sprintf("likely_intended: want %s, got %s", w, g)}
	}
	return nil
}
