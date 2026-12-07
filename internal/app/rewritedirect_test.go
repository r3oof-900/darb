package app

import (
	"path/filepath"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/paths"
)

// Item 40: a principal that reads directly and may rewrite the bucket
// policy keeps the access when only its direct read is removed: the
// rewrite is an edge of the graph, so a cut of the read alone is no cut
// and the check after a cut sees it (before, the rewrite edge was not
// built when the access was already there).
func TestRewriteSurvivesTheDirectCut(t *testing.T) {
	t.Parallel()
	in := scansFor(t, copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", "39_rewrite_with_direct", "read_alone")))["normalized.golden.json"]
	l, err := Load(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Analyze(l, in.Config, DefaultFailOn)
	if err != nil {
		t.Fatal(err)
	}
	g := a.AccessGraph
	const ci, pii = "arn:aws:iam::111122223333:user/ci", "arn:aws:s3:::acme-customer-pii"
	direct := map[graph.EdgeID]bool{}
	rewrite := false
	for i := 0; i < g.NumEdges(); i++ {
		e := g.Edge(graph.EdgeID(i))
		from := g.Node(e.From)
		if from.Identity == ci && from.Kind == model.KindIAMUser && g.Node(e.To).Identity == pii && e.Kind == graph.CanRead {
			direct[graph.EdgeID(i)] = true
		}
		rewrite = rewrite || e.Kind == graph.CanEscalate && e.Sub == "rewrite-resource-policy" && from.Identity == ci
	}
	if len(direct) != 1 || !rewrite {
		t.Fatalf("direct reads %d, rewrite edge %t", len(direct), rewrite)
	}
	entry, jewel := graph.NodeID(-1), graph.NodeID(-1)
	for i := range g.NumNodes() {
		n := g.Node(graph.NodeID(i))
		switch {
		case n.Kind == model.KindAccessKeys && n.Identity == ci+"#access-keys":
			entry = graph.NodeID(i)
		case n.Kind == model.KindS3Bucket && n.Identity == pii:
			jewel = graph.NodeID(i)
		}
	}
	if entry < 0 || jewel < 0 {
		t.Fatal("entry or jewel not in the graph")
	}
	if !paths.Reachable(g.Without(direct), entry)[jewel] {
		t.Fatal("without its direct read, ci must still reach the bucket through the rewrite")
	}
}
