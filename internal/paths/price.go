package paths

import (
	"slices"

	"github.com/r3oof-900/darb/internal/graph"
)

// span: the steps of one change, steps[at : at+n].
type span struct{ at, n int }

// pricer builds the steps of a cut, one per change.
type pricer struct {
	g     *graph.Graph
	steps []Step
	at    map[string]span
}

// price: the steps of the chosen ways and what they cost together. Each
// change is one step at its price once (item 43), its parts as steps when
// its side has several (item 32): a statement change at its dearest way
// (dear, the finding's network: cutnet.dearest; otherwise among ws), a
// detach at its group's price, a resolve step at 0. A step lists every
// chosen edge it breaks. The steps' costs sum to the cost.
func price(g *graph.Graph, ws []Way, dear ...map[string]int64) (cost int64, steps []Step, pending bool) {
	p := &pricer{g: g, at: map[string]span{}}
	for i := range ws {
		pending = p.way(&ws[i]) || pending
	}
	if len(dear) > 0 {
		for name, sp := range p.at {
			if d, own := dear[0][name], total(p.steps[sp.at:sp.at+sp.n]); d > own {
				p.steps[sp.at].Cost += d - own
			}
		}
	}
	for i := range p.steps {
		cost += p.steps[i].Cost
	}
	return cost, p.steps, pending
}

// way adds the changes of one way; true when it has a resolve step.
func (p *pricer) way(way *Way) bool {
	side := ""
	if way.Fix >= 0 {
		side = p.g.Edge(way.Edge).Fixes[way.Fix].Side
	}
	ps := parts(p.g, way)
	k := 0
	if way.HasKnown {
		own := knownSteps(p.g, way, side)
		sp, ok := p.at[ps[0]]
		p.add(ps[0], own, way, ok && way.Known > total(p.steps[sp.at:sp.at+sp.n]), true)
		k = 1
	}
	for _, d := range way.Detach {
		s := Step{Edge: way.Edge, Fix: way.Fix, Side: side, Kind: graph.FixRevoke, Policy: d.Policy, Cost: d.Cost}
		sp, ok := p.at[ps[k]]
		p.add(ps[k], []Step{s}, way, ok && d.Cost > p.steps[sp.at].Cost, false)
		k++
	}
	for _, r := range way.Resolve {
		p.add(ps[k], []Step{{Edge: way.Edge, Fix: way.Fix, Side: side, Kind: graph.FixResolve, Policy: r.Policy, Resolve: r.Command}}, way, false, false)
		k++
	}
	return len(way.Resolve) > 0
}

// add: the steps own of change name, for way. dearer: own prices the
// change (and names it) instead of the steps listed; known: own are the
// parts of the way's side (their statements are named), not a detach or a
// resolve step.
func (p *pricer) add(name string, own []Step, way *Way, dearer, known bool) {
	part := func(n int) int {
		if known {
			return n
		}
		return -1
	}
	sp, ok := p.at[name]
	if !ok {
		p.at[name] = span{len(p.steps), len(own)}
		for n := range own {
			withEdge(p.g, &own[n], way, part(n))
			p.steps = append(p.steps, own[n])
		}
		return
	}
	if dearer && len(own) == sp.n {
		for n := range own {
			old := &p.steps[sp.at+n]
			own[n].Edges, own[n].Grants, own[n].Actions, own[n].Requires = old.Edges, old.Grants, old.Actions, old.Requires
			p.steps[sp.at+n] = own[n]
		}
	}
	for n := range sp.n {
		withEdge(p.g, &p.steps[sp.at+n], way, part(n))
	}
}

func total(ss []Step) int64 {
	var t int64
	for i := range ss {
		t += ss[i].Cost
	}
	return t
}

// withEdge adds a way's edge to a step, and the statements and actions of
// its side's part n (0: the side, then its With parts; -1: none, a detach
// or a resolve step), and the side's requirements.
func withEdge(g *graph.Graph, s *Step, way *Way, n int) {
	if !slices.Contains(s.Edges, way.Edge) {
		s.Edges = append(slices.Clone(s.Edges), way.Edge)
	}
	if way.Fix < 0 || n < 0 {
		return
	}
	fx := &g.Edge(way.Edge).Fixes[way.Fix]
	part := fx
	if n > 0 && n <= len(fx.With) {
		part = &fx.With[n-1]
	}
	for _, gr := range part.Grants {
		if !slices.Contains(s.Grants, gr) {
			s.Grants = append(slices.Clone(s.Grants), gr)
		}
	}
	for _, a := range part.Actions {
		if !slices.Contains(s.Actions, a) {
			s.Actions = append(slices.Clone(s.Actions), a)
		}
	}
	for _, r := range fx.Requires {
		if !slices.ContainsFunc(s.Requires, func(x graph.Requirement) bool { return x.From == r.From && x.On == r.On }) {
			s.Requires = append(slices.Clone(s.Requires), r)
		}
	}
}
