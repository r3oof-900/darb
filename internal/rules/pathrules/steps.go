package pathrules

import (
	"cmp"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
)

// steps: one fix step per change (item 43), named by what it changes (item
// 44), with every edge of the finding it breaks.
func steps(g *graph.Graph, ss []paths.Step, cut bool) []rules.FixStep {
	var all []graph.EdgeID // a cut's edges: they meet its requirements
	if cut {
		for i := range ss {
			all = append(all, ss[i].Edges...)
		}
	}
	out := make([]rules.FixStep, 0, len(ss))
	for i := range ss {
		s := &ss[i]
		edges := described(g, s)
		f := rules.FixStep{
			Edge: edges[0], Side: s.Side, Kind: s.Kind, Policy: label(g, s), Cost: s.Cost, Resolve: s.Resolve,
			Requires: requiresOf(g, s, all),
		}
		if len(edges) > 1 {
			f.Edges = edges
		}
		out = append(out, f)
	}
	resolve := func(f *rules.FixStep) int {
		if f.Kind == graph.FixResolve {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(out, func(a, b rules.FixStep) int {
		return cmp.Or(strings.Compare(a.Edge, b.Edge), resolve(&a)-resolve(&b)) // a change before a resolve step on one edge
	})
	// The same step twice is listed once (item 40): a synthetic principal
	// keeps its principal's identity.
	return slices.CompactFunc(out, func(a, b rules.FixStep) bool {
		return a.Edge == b.Edge && slices.Equal(a.Edges, b.Edges) && a.Side == b.Side && a.Kind == b.Kind && a.Policy == b.Policy &&
			a.Cost == b.Cost && a.Resolve == b.Resolve && slices.EqualFunc(a.Requires, b.Requires, sameRequirement)
	})
}

// described: the edges a step breaks, as they read in a report, each once,
// sorted (a synthetic principal's edge reads as its principal's).
func described(g *graph.Graph, s *paths.Step) []string {
	var edges []string
	for _, e := range s.Edges {
		if d := g.Describe(e); !slices.Contains(edges, d) {
			edges = append(edges, d)
		}
	}
	if len(edges) == 0 {
		edges = []string{g.Describe(s.Edge)}
	}
	slices.Sort(edges)
	return edges
}

func sameRequirement(x, y rules.Requirement) bool {
	return slices.Equal(x.Remove, y.Remove) && x.From == y.From && x.On == y.On && x.Unknown == y.Unknown
}

// requiresOf (item 41): what the step's sides need besides itself (the
// principal's rewrite of the same resource). A requirement the step meets
// itself (its change also breaks the rewrite: one statement grants the read
// and the Put*) is not one, nor one another step of the same cut meets
// (cut: that cut's edges; item 45).
func requiresOf(g *graph.Graph, s *paths.Step, cut []graph.EdgeID) []rules.Requirement {
	if s.Fix < 0 || s.Kind == graph.FixResolve {
		return nil // a resolve decides an unknown, it changes nothing: no requirement
	}
	var out []rules.Requirement
	for _, r := range s.Requires {
		if breaksRewrite(g, s.Edges, r.From, r.On) || breaksRewrite(g, cut, r.From, r.On) {
			continue
		}
		out = append(out, rules.Requirement{Remove: slices.Clone(r.Remove), From: r.From, On: r.On, Unknown: r.Unknown})
	}
	return out
}

// label names what a step changes (item 44). A revoke names each
// statement and every action it removes; a narrow what the statement stops
// granting, on which resources, and what it keeps. A step with no recorded
// statement (a detach, a KMS grant, a fact side) keeps its policy's name.
func label(g *graph.Graph, s *paths.Step) string {
	if len(s.Grants) == 0 || s.Kind != graph.FixRevoke && s.Kind != graph.FixNarrow {
		return s.Policy
	}
	var parts []string
	for _, gr := range s.Grants {
		st, ok := g.Statement(gr.Policy, gr.Statement)
		if !ok {
			return s.Policy
		}
		name := gr.Policy + " " + st.Name(gr.Statement)
		if s.Kind == graph.FixRevoke {
			parts = append(parts, name+" ("+actionList(&st)+")")
			continue
		}
		parts = append(parts, name+": "+narrowed(g, s, &st))
	}
	return strings.Join(parts, "; ")
}

// actionList: a statement's actions, or what a NotAction leaves out.
func actionList(st *graph.Statement) string {
	if st.NotAction {
		return "every action but " + strings.Join(st.Actions, ", ")
	}
	return strings.Join(st.Actions, ", ")
}

// narrowed: what a narrow takes from a statement, on which resources (an
// identity side) or from which principals (a resource or trust side), and
// that the rest of what it grants stays.
func narrowed(g *graph.Graph, s *paths.Step, st *graph.Statement) string {
	var whom []string
	for _, e := range s.Edges {
		n := g.Edge(e).To
		if s.Side != graph.SideIdentity {
			n = g.Edge(e).From
		}
		if t := g.Node(n).Identity; !slices.Contains(whom, t) {
			whom = append(whom, t)
		}
	}
	slices.Sort(whom)
	removed := slices.Clone(s.Actions)
	slices.Sort(removed)
	where := " on "
	if s.Side != graph.SideIdentity {
		where = " to "
	}
	return "stop granting " + strings.Join(removed, ", ") + where + strings.Join(whom, ", ") +
		"; the rest of what it grants (" + actionList(st) + ") stays"
}

// breaksRewrite: one of edges is an edge of from's rewritten node to on
// (the rewrite of on's policy, cut where the Put* is granted).
func breaksRewrite(g *graph.Graph, edges []graph.EdgeID, from, on string) bool {
	return slices.ContainsFunc(edges, func(id graph.EdgeID) bool {
		e := g.Edge(id)
		return g.Node(e.From).Kind == model.KindRewritten && g.Node(e.From).Identity == from && g.Node(e.To).Identity == on
	})
}

// cutOptions: the input's cut options, or the default pricing.
func cutOptions(in *rules.Input) *paths.Options {
	if in.Cuts == nil {
		return &paths.Options{Cost: func(graph.EdgeID) int64 { return paths.Default }}
	}
	return in.Cuts
}
