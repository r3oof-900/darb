package graph

// Without returns a copy of g without the given edges, nor any derived edge
// that stands for one of them: what the graph is once a cut is made. Nodes
// keep their IDs; edges are renumbered.
func (g *Graph) Without(remove map[EdgeID]bool) *Graph {
	b := NewBuilder()
	for i := range g.nodes {
		b.Node(g.nodes[i].ID, g.nodes[i].Kind, g.nodes[i].Identity)
		b.SetAdmin(g.nodes[i].ID, g.nodes[i].Admin)
	}
	ids := map[EdgeID]EdgeID{}
	for _, derived := range []bool{false, true} {
		for i := range g.edges {
			e := g.edges[i]
			if remove[EdgeID(i)] || (len(e.Under) > 0) != derived {
				continue
			}
			under := make([]EdgeID, 0, len(e.Under))
			for _, u := range e.Under {
				if n, ok := ids[u]; ok {
					under = append(under, n)
				}
			}
			if len(under) != len(e.Under) {
				continue // an edge it stands for is gone
			}
			e.Under = under
			ids[EdgeID(i)] = b.Edge(&e)
		}
	}
	return b.Build()
}
