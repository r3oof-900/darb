package serve

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/r3oof-900/darb/pkg/schema"
)

// graphNode is one node of a drawn path.
type graphNode struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Lane: entry, identity, access or jewel (lane).
	Lane string `json:"lane"`
}

// graphEdge is one edge of a drawn path: a hop of the finding (Part: one
// of the edges a derived read stands for: the read, the decrypt, the key
// protecting the data; an edge that is a hop of any drawn path is not a
// part, so the page draws only true parts thinner).
type graphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
	// Cut: "cut" when the fix changes it, "resolve" when it decides an
	// unknown on it (as in hops).
	Cut  string `json:"cut,omitempty"`
	Part bool   `json:"part,omitempty"`
	// Intended: "declared" (an intended_access entry of darb.yaml) or
	// "likely" (the finding's likely_intended: a bucket policy names the
	// principal exactly).
	Intended string `json:"intended,omitempty"`
	// Paths: the fingerprints of the drawn paths it is on.
	Paths []string `json:"paths"`
}

// graphBody is GET /api/v1/graph: the nodes and edges of the paths asked
// for (one, or the N most severe), never the whole graph.
type graphBody struct {
	Paths []string    `json:"paths"`
	Nodes []graphNode `json:"nodes"`
	Edges []graphEdge `json:"edges"`
}

func (s *Server) graph(w http.ResponseWriter, r *http.Request) {
	rep := s.report(w)
	if rep == nil {
		return
	}
	q := r.URL.Query()
	id, top := q.Get("path"), q.Get("top")
	all := pathFindings(rep)
	var chosen []schema.Finding
	switch {
	case (id == "") == (top == ""):
		fail(w, http.StatusBadRequest, "ask for one path (path=<fingerprint>) or the most severe (top=N, 1-50)")
		return
	case id != "":
		i := slices.IndexFunc(all, func(f schema.Finding) bool { return f.Fingerprint == id })
		if i < 0 {
			fail(w, http.StatusNotFound, "no path finding has this fingerprint")
			return
		}
		chosen = all[i : i+1]
	default:
		n, err := strconv.Atoi(top)
		if err != nil || n < 1 || n > maxTop {
			fail(w, http.StatusBadRequest, "top is 1-50")
			return
		}
		chosen = all[:min(n, len(all))]
	}
	writeJSON(w, http.StatusOK, draw(rep, chosen))
}

// draw: the nodes and edges of the findings' hops, each once.
func draw(rep *schema.Report, fs []schema.Finding) graphBody {
	g := &drawing{body: graphBody{Paths: []string{}, Nodes: []graphNode{}, Edges: []graphEdge{}}, nodes: map[string]int{}, edges: map[[3]string]int{}}
	for i := range fs {
		f := &fs[i]
		g.body.Paths = append(g.body.Paths, f.Fingerprint)
		for k, h := range f.Hops {
			g.node(h.From, h.FromKind, lane(h.FromKind, k == 0, false))
			g.node(h.To, h.ToKind, lane(h.ToKind, false, k == len(f.Hops)-1))
			g.edge(&h, false, intended(rep, f, &h), f.Fingerprint)
			for p := range h.Parts {
				part := &h.Parts[p]
				g.node(part.From, part.FromKind, lane(part.FromKind, false, false))
				g.node(part.To, part.ToKind, lane(part.ToKind, false, part.To == f.Jewel))
				g.edge(part, true, intended(rep, f, part), f.Fingerprint)
			}
		}
	}
	return g.body
}

type drawing struct {
	body  graphBody
	nodes map[string]int
	edges map[[3]string]int
}

// lanes: a node's lane is the most telling one it has on any drawn path.
var laneRank = map[string]int{"jewel": 0, "entry": 1, "identity": 2, "access": 3}

func (g *drawing) node(id, kind, ln string) {
	if i, ok := g.nodes[id]; ok {
		if laneRank[ln] < laneRank[g.body.Nodes[i].Lane] {
			g.body.Nodes[i].Lane = ln
		}
		return
	}
	g.nodes[id] = len(g.body.Nodes)
	g.body.Nodes = append(g.body.Nodes, graphNode{ID: id, Kind: kind, Lane: ln})
}

func (g *drawing) edge(h *schema.Hop, part bool, intended, path string) {
	k := [3]string{h.From, h.To, h.Kind}
	if i, ok := g.edges[k]; ok {
		e := &g.body.Edges[i]
		e.Part = e.Part && part
		if !slices.Contains(e.Paths, path) {
			e.Paths = append(e.Paths, path)
		}
		return
	}
	g.edges[k] = len(g.body.Edges)
	g.body.Edges = append(g.body.Edges, graphEdge{From: h.From, To: h.To, Kind: h.Kind, Cut: h.Cut, Part: part, Intended: intended, Paths: []string{path}})
}

// intended: "declared" when darb.yaml declares the access, "likely" when the
// finding names it as likely intended, else "".
func intended(rep *schema.Report, f *schema.Finding, h *schema.Hop) string {
	for _, ia := range rep.IntendedAccess {
		if ia.Principal == h.From && strings.TrimSuffix(ia.Resource, "/*") == h.To {
			return "declared"
		}
	}
	for _, li := range f.LikelyIntended {
		if li.Principal == h.From && li.Resource == h.To {
			return "likely"
		}
	}
	return ""
}
