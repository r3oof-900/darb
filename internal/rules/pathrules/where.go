package pathrules

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/arn"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
)

// pathWhere: where each step of a path is written (DARB-PATH-001): its
// granting statements, or the Kubernetes object it starts from, and the
// change the fix makes to the steps it cuts. A derived read is drawn as
// what it stands for, as the hops are.
func pathWhere(in *rules.Input, path paths.Path, ways []paths.Way, entry *rules.Entry) *rules.Where {
	g := in.Graph
	docs := documents(in.Inventory)
	w := &rules.Where{Start: entry.Reason, Exposures: exposures(in, path, entry.Reason)}
	for _, id := range path {
		e := g.Edge(id)
		if len(e.Under) == 0 {
			w.Steps = append(w.Steps, whereStep(in, docs, id, ways))
			continue
		}
		for _, u := range e.Under {
			w.Steps = append(w.Steps, whereStep(in, docs, u, ways))
			if ue := g.Edge(u); ue.Kind == graph.CanDecrypt && ue.For != graph.NoNode {
				w.Steps = append(w.Steps, protects(in, ue))
			}
		}
	}
	return w
}

// whereStep: one edge, the statements of every side that grants it, the
// actions they grant, and the change the cut makes to it.
func whereStep(in *rules.Input, docs map[string]policyDoc, id graph.EdgeID, ways []paths.Way) rules.WhereStep {
	g := in.Graph
	e := g.Edge(id)
	from, to := g.Node(e.From), g.Node(e.To)
	label := graph.Label(e)
	if e.Kind == graph.CanEscalate && e.Sub != "" {
		label += "[" + e.Sub + "]"
	}
	s := rules.WhereStep{Kind: label, From: from.Identity, To: to.Identity, FromKind: string(from.Kind), ToKind: string(to.Kind)}
	seen := granting(docs, e, &s)
	if from.Kind == model.KindK8sWorkload || from.Kind == model.KindK8sServiceAcct {
		s.Location = k8sSource(in.Inventory, from.ID)
		if s.Location.File() == "" {
			s.Read = kubectlGet(from.Identity)
		}
	}
	s.Cut = whereCut(in, e, id, ways, seen)
	return s
}

// granting fills a step's actions and statements from every side of the
// edge (and the sides each needs along): the statements by grant, each
// with the lines that grant the step's actions marked.
func granting(docs map[string]policyDoc, e *graph.Edge, s *rules.WhereStep) map[graph.Grant]int {
	seen := map[graph.Grant]int{}
	var walk func(fx *graph.Fix)
	walk = func(fx *graph.Fix) {
		for _, a := range fx.Actions {
			if !slices.Contains(s.Actions, a) {
				s.Actions = append(s.Actions, a)
			}
		}
		for _, gr := range fx.Grants {
			if _, ok := seen[gr]; ok {
				continue
			}
			if ws, ok := rules.StatementWhere(docs[gr.Policy].doc, docs[gr.Policy].def, gr.Statement); ok {
				seen[gr] = len(s.Statements)
				s.Statements = append(s.Statements, ws)
			}
		}
		for i := range fx.With {
			walk(&fx.With[i])
		}
	}
	for i := range e.Fixes {
		walk(&e.Fixes[i])
	}
	slices.Sort(s.Actions)
	for i := range s.Statements {
		s.Statements[i].Highlight = actionLines(s.Statements[i].JSON, s.Actions)
	}
	return seen
}

// whereCut: the change the cut makes to the edge (a way that changes
// something: a known side or a detach); nil when the cut leaves it.
func whereCut(in *rules.Input, e *graph.Edge, id graph.EdgeID, ways []paths.Way, seen map[graph.Grant]int) *rules.WhereCut {
	for _, w := range ways {
		if w.Edge != id || !w.HasKnown && len(w.Detach) == 0 {
			continue
		}
		c := &rules.WhereCut{Users: users(in.Graph, e.From)}
		if w.Fix >= 0 && w.Fix < len(e.Fixes) {
			fx := &e.Fixes[w.Fix]
			c.Side, c.Kind, c.Policy, c.Actions = fx.Side, fx.Kind, fx.Policy, slices.Clone(fx.Actions)
			for _, gr := range fx.Grants {
				if i, ok := seen[gr]; ok {
					c.Statements = append(c.Statements, i)
				}
			}
		}
		return c
	}
	return nil
}

// protects: the key protecting the data, a fact of the data's encryption
// settings; for an account read, where to see them.
func protects(in *rules.Input, decrypt *graph.Edge) rules.WhereStep {
	g := in.Graph
	key, data := g.Node(decrypt.To), g.Node(decrypt.For)
	s := rules.WhereStep{
		Kind: string(graph.Protects), From: key.Identity, To: data.Identity,
		FromKind: string(key.Kind), ToKind: string(data.Kind),
	}
	if loc := rules.SourceOf(in.Inventory, data.ID); loc.File() != "" || loc.ARN() == "" {
		return s
	}
	a := rules.ParseARN(data.Identity)
	reads := map[model.NodeKind][]string{
		model.KindS3Bucket: {"aws", "s3api", "get-bucket-encryption", "--bucket", a.Name},
		model.KindSecret:   {"aws", "secretsmanager", "describe-secret", "--secret-id", data.Identity, "--query", "KmsKeyId", "--region", a.Region},
	}
	if r, ok := reads[data.Kind]; ok {
		s.Read = [][]string{r}
	}
	return s
}

// users: who uses a principal: the identities with an edge that assumes it
// or runs as it, and those that run as them in turn.
func users(g *graph.Graph, n graph.NodeID) []string {
	var out []string
	add := func(to graph.NodeID) []graph.NodeID {
		var next []graph.NodeID
		for i := range g.NumEdges() {
			e := g.Edge(graph.EdgeID(i))
			if e.To != to || e.Kind != graph.Assumes && e.Kind != graph.RunsAs {
				continue
			}
			if id := g.Node(e.From).Identity; !slices.Contains(out, id) {
				out = append(out, id)
				next = append(next, e.From)
			}
		}
		return next
	}
	for _, m := range add(n) {
		add(m)
	}
	slices.Sort(out)
	return out
}

// policyDoc is a policy document and, for a documented default the
// input does not state, its DocumentedDefaults key.
type policyDoc struct {
	doc *model.PolicyDocument
	def string
}

// documents: every policy document of the inventory by ID.
func documents(inv *model.Inventory) map[string]policyDoc {
	out := map[string]policyDoc{}
	add := func(d *model.PolicyDocument) {
		if d != nil {
			out[d.ID()] = policyDoc{doc: d}
		}
	}
	for _, ap := range slices.Concat(inv.Policies, inv.Boundaries) {
		if ap.Doc != nil {
			out[ap.Doc.ID()] = policyDoc{doc: ap.Doc, def: ap.Default}
		}
	}
	for _, t := range inv.Trusts {
		add(t.Policy())
	}
	for _, gr := range inv.Groups {
		for _, d := range gr.Policies {
			add(d)
		}
	}
	return out
}

// actionLines: the lines of a statement's JSON (from 1) under "Action"
// whose value matches one of actions (IAM action names are matched
// without regard to case).
func actionLines(js string, actions []string) []int {
	var out []int
	inAction, inList := false, false
	for i, line := range strings.Split(js, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case inList:
			if strings.HasPrefix(t, "]") {
				inList, inAction = false, false
				continue
			}
		case strings.HasPrefix(t, `"Action":`):
			inAction = true
			t = strings.TrimSpace(strings.TrimPrefix(t, `"Action":`))
			if t == "[" {
				inList = true
				continue
			}
		default:
			continue
		}
		if inAction && matchesAny(strings.Trim(t, `",`), actions) {
			out = append(out, i+1)
		}
		if !inList {
			inAction = false
		}
	}
	return out
}

func matchesAny(pattern string, actions []string) bool {
	p := arn.Compile(strings.ToLower(pattern), arn.Plain)
	for _, a := range actions {
		if p.Match(strings.ToLower(a)) {
			return true
		}
	}
	return false
}
