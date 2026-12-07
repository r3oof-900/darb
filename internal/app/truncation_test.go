package app

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/access"
	"github.com/r3oof-900/darb/internal/coverage"
	"github.com/r3oof-900/darb/pkg/schema"
)

// Item 36: a truncated path listing is a note on the pair, never a gap
// (no tolerance, no exit 3), shown by the console and SARIF; a finding is
// marked truncated only when the paths it lists reach the cap, never
// because the pair's listing counted dominated escalations it does not
// show (the live case: paths_found 1, paths_truncated true).
func TestTruncationIsPerFinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		variant string
		cap     int  // paths.max_per_pair (0: the default, 100)
		capped  bool // a finding lists exactly cap paths and is truncated
	}{
		{"vulnerable", 0, false},  // the pair stops at 100, its direct finding lists 1 path
		{"k8s_escalate", 0, true}, // the escalation finding lists 100 of its own paths
		{"k8s_escalate", 2, true}, // and 2 at a cap of 2
	} {
		t.Run(tc.variant, func(t *testing.T) {
			in := scansFor(t, copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", "34_shortest_paths", tc.variant)))["normalized.golden.json"]
			if tc.cap > 0 {
				cfg := *in.Config
				cfg.Paths.MaxPerPair = tc.cap
				in.Config = &cfg
			}
			l, err := Load(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			a, err := Analyze(l, in.Config, DefaultFailOn)
			if err != nil {
				t.Fatal(err)
			}
			maxPaths := in.Config.Paths.MaxPerPair
			capped := false
			for i := range a.Findings {
				f := &a.Findings[i]
				if f.Kind != "path" {
					continue
				}
				if f.Paths < 1 {
					t.Errorf("%s %s: paths_found %d", f.Rule, f.Entry, f.Paths)
				}
				if f.Paths < maxPaths && f.Truncated {
					t.Errorf("%s %s: lists %d < %d paths but is marked truncated", f.Rule, f.Entry, f.Paths, maxPaths)
				}
				capped = capped || f.Truncated
			}
			if capped != tc.capped {
				t.Errorf("a finding truncated: %t, want %t", capped, tc.capped)
			}
			if slices.ContainsFunc(a.Gaps, func(g coverage.Gap) bool { return strings.Contains(g.Detail, "stopped at") }) {
				t.Error("a truncated listing is a note, not a gap")
			}
			if !slices.ContainsFunc(a.Notes, func(n access.Note) bool { return n.Kind == schema.NotePathsTruncated }) {
				t.Fatal("no paths-truncated note")
			}
			r := Report(a, in.Config, DefaultFailOn)
			if r.ExitCode == 3 {
				t.Error("a truncated listing never makes the exit code 3")
			}
			for format, want := range map[string]string{"console": "note: paths of ", "sarif": `"level": "note"`} {
				var out bytes.Buffer
				if err := Write(&out, format, r); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "paths.max_per_pair") {
					t.Errorf("%s does not show the note with its cap", format)
				}
			}
		})
	}
}
