package app

import (
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
)

// noEdges reports every edge between nodes the expected file forbids.
func noEdges(forbidden []expectedNoEdge, g *graph.Graph) []string {
	var out []string
	for _, ne := range forbidden {
		for i := range g.NumEdges() {
			id := graph.EdgeID(i)
			e := g.Edge(id)
			if g.Node(e.From).Identity == ne.From && g.Node(e.To).Identity == ne.To {
				out = append(out, "edge must not exist: "+g.Describe(id))
			}
		}
	}
	return out
}

// The no_edges check finds an edge that exists (the account's own read).
func TestNoEdgesDetects(t *testing.T) {
	t.Parallel()
	a := analyzeVariant(t, "14_same_names_two_accounts/vulnerable", nil)
	own := []expectedNoEdge{{From: "arn:aws:iam::111122223333:role/app", To: "arn:aws:s3:::data-111122223333"}}
	if got := noEdges(own, a.AccessGraph); len(got) == 0 {
		t.Fatal("an existing edge must be reported")
	}
}
