package app

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
)

// Item 39: the read of a prefix grant names the objects the attacker reads
// ("objects under <prefix>"), and the key darb names for them (runes of the
// private use area) never reaches a report.
func TestPrefixReadEvidence(t *testing.T) {
	t.Parallel()
	const covers = "objects under arn:aws:s3:::acme-customer-pii/orders/"
	for _, v := range []string{"prefix_read", "partial_deny", "kms_nested", "object_tag"} {
		a := analyzeVariant(t, "38_prefix_grant/"+v, nil)
		g := a.AccessGraph
		found := false
		for i := range g.NumEdges() {
			if e := g.Edge(graph.EdgeID(i)); e.Kind == graph.CanRead {
				found = found || slices.Contains(e.Evidence, covers) || slices.Contains(e.Evidence, "objects under arn:aws:s3:::acme-customer-pii/orders/2025/")
			}
		}
		if !found {
			t.Errorf("%s: no read says which objects it covers", v)
		}
	}
	variants, err := filepath.Glob(filepath.Join(repoRoot(t), "tests", "fixtures", "38_prefix_grant", "*"))
	if err != nil || len(variants) == 0 {
		t.Fatal("no variant of scenario 38", err)
	}
	for _, v := range variants {
		in := scansFor(t, copyTree(t, v))["normalized.golden.json"]
		l, err := Load(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		a, err := Analyze(l, in.Config, DefaultFailOn)
		if err != nil {
			t.Fatal(err)
		}
		r := Report(a, in.Config, DefaultFailOn)
		for _, format := range []string{"console", "json", "sarif", "markdown", "html"} {
			var out bytes.Buffer
			if err := Write(&out, format, r); err != nil {
				t.Fatal(err)
			}
			if strings.ContainsAny(out.String(), "\uE000\uE001") || strings.Contains(strings.ToLower(out.String()), `\ue000`) {
				t.Errorf("%s, %s: the chosen key's runes reach the report", filepath.Base(v), format)
			}
		}
	}
}
