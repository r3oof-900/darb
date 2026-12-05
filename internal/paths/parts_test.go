package paths

import (
	"testing"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
)

// Item 45 (the live case: a leaked-key user and a public bucket): one
// statement is part of a side of two parts (the direct read, granted by the
// identity statement and by the bucket policy) and the whole of another side
// (the read after the bucket policy is rewritten). It is one change: one
// step, at its dearest (4), naming both edges; the bucket policy's part is
// a step of its own. Before, the side of two parts was one change, so the
// statement was listed twice (3 and 4).
func TestOneStatementInTwoSidesIsOneStep(t *testing.T) {
	x := newTG()
	identity := graph.Grant{Policy: "user#inline/read", Statement: 0}
	bucket := graph.Grant{Policy: "bucket#bucket-policy", Statement: 0}
	direct := x.b.Edge(&graph.Edge{
		From: x.n("user"), To: x.n("bucket"), Kind: graph.CanRead, For: graph.NoNode, Verdict: eval.Allow, Confidence: graph.High,
		Fixes: []graph.Fix{{
			Side: graph.SideIdentity, Kind: graph.FixRevoke, Policy: "user#inline/read", Cost: 3, Grants: []graph.Grant{identity},
			With: []graph.Fix{{Side: graph.SideResource, Kind: graph.FixRevoke, Policy: "bucket policy", Cost: 4, Grants: []graph.Grant{bucket}}},
		}},
	})
	rewritten := x.b.Edge(&graph.Edge{
		From: x.n("user (rewritten)"), To: x.n("bucket"), Kind: graph.CanRead, For: graph.NoNode, Verdict: eval.Allow, Confidence: graph.High,
		Fixes: []graph.Fix{{Side: graph.SideIdentity, Kind: graph.FixRevoke, Policy: "user#inline/read", Cost: 4, Grants: []graph.Grant{identity}}},
	})
	g := x.b.Build()
	var ws []Way
	for _, id := range []graph.EdgeID{direct, rewritten} {
		ws = append(ws, ways(g, edgeOf(g, id), &Options{Cost: func(graph.EdgeID) int64 { return Default }})...)
	}
	cost, steps, _ := price(g, ws)
	if len(steps) != 2 {
		t.Fatalf("want two steps (the statement, the bucket policy), got %+v", steps)
	}
	if steps[0].Policy != "user#inline/read" || steps[0].Cost != 4 || len(steps[0].Edges) != 2 {
		t.Errorf("the statement: one step at 4 naming both edges, got %+v", steps[0])
	}
	if steps[1].Side != graph.SideResource || steps[1].Cost != 4 {
		t.Errorf("the bucket policy: its own step at 4, got %+v", steps[1])
	}
	if cost != 8 {
		t.Errorf("cost %d, want 8 (each change once)", cost)
	}
}

// edgeOf: the built graph's ID of the edge the builder returned as id (the
// builder renumbers; here the edges keep their order by source).
func edgeOf(g *graph.Graph, id graph.EdgeID) graph.EdgeID {
	for i := range g.NumEdges() {
		if e := g.Edge(graph.EdgeID(i)); (id == 0) == (g.Node(e.From).Identity == "user") {
			return graph.EdgeID(i)
		}
	}
	return id
}
