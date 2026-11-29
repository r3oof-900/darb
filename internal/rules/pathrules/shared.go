package pathrules

import (
	"cmp"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
)

// sharedFixes: every resource or policy one change to which breaks two or
// more chokepoint edges: a resource (or trust) policy, an identity policy
// (an inline policy is named by its principal, a managed one by its ARN).
func sharedFixes(g *graph.Graph, ws []paths.Way) []string {
	edges := map[string]map[graph.EdgeID]bool{}
	add := func(key string, id graph.EdgeID) {
		if edges[key] == nil {
			edges[key] = map[graph.EdgeID]bool{}
		}
		edges[key][id] = true
	}
	for _, w := range ws {
		if w.Fix < 0 {
			continue
		}
		for _, key := range shareKeys(g, &w) {
			add(key, w.Edge)
		}
	}
	var out []string
	for k, ids := range edges {
		if len(ids) > 1 {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// shareKeys: what one change to which breaks this way: its resource (or
// trust) policy, or the identity policies of its own statements (an inline
// policy named by its principal, a managed one by its ARN).
func shareKeys(g *graph.Graph, w *paths.Way) []string {
	e := g.Edge(w.Edge)
	fx := &e.Fixes[w.Fix]
	switch {
	case fx.Resource != "" && (fx.Side == graph.SideResource || fx.Side == graph.SideTrust):
		return []string{fx.Resource}
	case fx.Side != graph.SideIdentity || !w.HasKnown:
		return nil
	}
	var out []string
	for _, gr := range fx.Grants {
		key := g.Node(e.From).Identity
		if strings.HasPrefix(gr.Policy, "arn:") && strings.Contains(gr.Policy, ":policy/") {
			key = gr.Policy
		}
		out = append(out, key)
	}
	return out
}

// alsoFixes: for each finding, the path findings of other rules (any entry
// and jewel) whose every path its cut breaks.
func alsoFixes(g *graph.Graph, all []built) {
	for i := range all {
		if !all[i].f.CutFinite() {
			continue
		}
		broken := map[graph.EdgeID]bool{}
		for _, id := range all[i].f.ChokepointEdge {
			broken[id] = true
		}
		for j := range all {
			o := &all[j]
			if o.f.Rule == all[i].f.Rule || !paths.Breaks(g, o.entry, o.jewel, &o.sel, broken) {
				continue
			}
			all[i].f.AlsoFixes = append(all[i].f.AlsoFixes, rules.FindingRef{Rule: o.f.Rule, Entry: o.f.Entry, Jewel: o.f.Jewel})
		}
		slices.SortFunc(all[i].f.AlsoFixes, func(a, b rules.FindingRef) int {
			return cmp.Or(strings.Compare(a.Rule, b.Rule), strings.Compare(a.Entry, b.Entry), strings.Compare(a.Jewel, b.Jewel))
		})
	}
}

// Dominated reports whether an escalation path is dominated (DESIGN.md §8):
// the source of its first CAN_ESCALATE reaches the jewel without one at a
// status at least as strong as the rest of the path.
func Dominated(g *graph.Graph, path paths.Path, jewel graph.NodeID) bool {
	k := slices.IndexFunc(path, func(id graph.EdgeID) bool { return g.Edge(id).Kind == graph.CanEscalate })
	return k >= 0 && isDominated(g, path, k, jewel)
}

// floorEvidence says why the score is the admin floor (item 26, SCORING.md
// 1.5); an explicit classification stays, and says so: the floor is about
// the identity taken over, not the data's value.
func floorEvidence(admin, class, by string) string {
	line := "severity floor: this path takes over " + admin
	if strings.HasPrefix(by, "config:") {
		line += "; the explicit classification " + class + " was kept"
	}
	return line
}
