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
	w := &rules.Where{Start: entry.Reason}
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
			if ws, ok := whereStatementOf(docs[gr.Policy], gr.Statement); ok {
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
	a := parseARN(data.Identity)
	reads := map[model.NodeKind][]string{
		model.KindS3Bucket: {"aws", "s3api", "get-bucket-encryption", "--bucket", a.name},
		model.KindSecret:   {"aws", "secretsmanager", "describe-secret", "--secret-id", data.Identity, "--query", "KmsKeyId", "--region", a.region},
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

// whereStatementOf: statement index of d as JSON, with where it is written:
// its lines when the files say, else the policy's own place in a file, or
// for a policy read from an account the Console page and the read-only
// commands that show it.
func whereStatementOf(pd policyDoc, index int) (rules.WhereStatement, bool) {
	d := pd.doc
	if d == nil {
		return rules.WhereStatement{}, false
	}
	stmts := d.Statements()
	for _, st := range stmts {
		if st.Index() != index {
			continue
		}
		ws := rules.WhereStatement{
			Index: index, Of: len(stmts), Sid: st.Sid(), JSON: rules.StatementJSON(st.Input()),
			Policy: d.ID(), PolicyKind: policyKind(d),
		}
		src := d.Source()
		switch s, written := d.StatementSource(index); {
		case pd.def != "":
			ws.Default = pd.def // not written anywhere
		case written:
			ws.Location = s.Location
		case src.File() != "" && !strings.Contains(d.ID(), ":aws:policy/"):
			ws.Location = *src
		case src.File() == "" && src.ARN() != "":
			ws.Console, ws.Read = console(d.ID())
		}
		return ws, true
	}
	return rules.WhereStatement{}, false
}

func policyKind(d *model.PolicyDocument) string {
	switch {
	case strings.HasSuffix(d.ID(), "#trust") || strings.HasSuffix(d.ID(), ".assume_role_policy"):
		return rules.WhereTrust
	case d.Kind() == model.PolicyResource:
		return rules.WhereResource
	}
	return rules.WhereIdentity
}

// console: the Console page and read-only AWS CLI commands of a policy read
// from an account, by the ID the snapshot gives it; none for an ID of
// another form.
func console(id string) (page []string, read [][]string) {
	base, part, _ := strings.Cut(id, "#")
	a := parseARN(base)
	if a.service == "iam" {
		return iamConsole(base, part, a)
	}
	switch {
	case part == "key-policy" && a.typ == "key":
		return []string{"KMS", "Customer managed keys", a.name, "Key policy"},
			[][]string{{"aws", "kms", "get-key-policy", "--key-id", base, "--policy-name", "default", "--region", a.region}}
	case strings.HasPrefix("#"+part, model.GrantDocMarker) && a.typ == "key":
		return nil, [][]string{{"aws", "kms", "list-grants", "--key-id", base, "--region", a.region}}
	case part == "bucket-policy" && a.service == "s3":
		return []string{"S3", "Buckets", a.name, "Permissions", "Bucket policy"},
			[][]string{{"aws", "s3api", "get-bucket-policy", "--bucket", a.name, "--query", "Policy", "--output", "text"}}
	case part == "resource-policy" && a.service == "secretsmanager":
		return []string{"Secrets Manager", "Secrets", a.name, "Resource permissions"},
			[][]string{{"aws", "secretsmanager", "get-resource-policy", "--secret-id", base, "--region", a.region}}
	case strings.HasPrefix(part, "resource-policy/") && a.service == "ssm":
		return nil, [][]string{{"aws", "ssm", "get-resource-policies", "--resource-arn", base, "--region", a.region}}
	}
	return nil, nil
}

// iamConsole: console for an IAM policy: a role's trust, an inline
// policy of a role, user or group, or a managed policy.
func iamConsole(base, part string, a arnParts) (page []string, read [][]string) {
	switch {
	case part == "trust" && a.typ == "role":
		return []string{"IAM", "Roles", a.name, "Trust relationships"},
			[][]string{{"aws", "iam", "get-role", "--role-name", a.name, "--query", "Role.AssumeRolePolicyDocument"}}
	case strings.HasPrefix(part, "inline/"):
		policy := strings.TrimPrefix(part, "inline/")
		switch a.typ {
		case "role":
			return []string{"IAM", "Roles", a.name, "Permissions", policy},
				[][]string{{"aws", "iam", "get-role-policy", "--role-name", a.name, "--policy-name", policy}}
		case "user":
			return []string{"IAM", "Users", a.name, "Permissions", policy},
				[][]string{{"aws", "iam", "get-user-policy", "--user-name", a.name, "--policy-name", policy}}
		case "group":
			return []string{"IAM", "User groups", a.name, "Permissions", policy},
				[][]string{{"aws", "iam", "get-group-policy", "--group-name", a.name, "--policy-name", policy}}
		}
	case part == "" && a.typ == "policy":
		return []string{"IAM", "Policies", a.name}, [][]string{
			{"aws", "iam", "get-policy", "--policy-arn", base, "--query", "Policy.DefaultVersionId"},
			{"aws", "iam", "get-policy-version", "--policy-arn", base, "--version-id", "DEFAULT_VERSION_ID"},
		}
	}
	return nil, nil
}

// arnParts are the parts of an ARN console needs: service, region, the
// resource type and the resource's last name.
type arnParts struct{ service, region, typ, name string }

func parseARN(s string) arnParts {
	f := strings.SplitN(s, ":", 6)
	if len(f) < 6 || f[0] != "arn" {
		return arnParts{}
	}
	p := arnParts{service: f[2], region: f[3]}
	res := f[5]
	switch f[2] {
	case "s3":
		p.name = res
	case "secretsmanager":
		p.typ, p.name, _ = strings.Cut(res, ":")
	default:
		typ, rest, _ := strings.Cut(res, "/")
		p.typ, p.name = typ, rest[strings.LastIndex(rest, "/")+1:]
	}
	return p
}

// kubectlGet: the read-only kubectl command that shows a Kubernetes
// object, by its identity (".../namespace/Kind/name"); none for another.
func kubectlGet(identity string) [][]string {
	f := strings.Split(identity, "/")
	if len(f) < 4 {
		return nil
	}
	ns, kind, name := f[len(f)-3], f[len(f)-2], f[len(f)-1]
	return [][]string{{"kubectl", "get", strings.ToLower(kind), name, "-n", ns, "-o", "yaml"}}
}

// k8sSource: where a workload or service account is written.
func k8sSource(inv *model.Inventory, id model.ID) model.SourceLocation {
	for _, sa := range inv.ServiceAccounts {
		if sa.ID == id {
			return sa.Source
		}
	}
	return rules.SourceOf(inv, id)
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
