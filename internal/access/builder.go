package access

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/r3oof-900/darb/internal/arn"
	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/eval/condition"
	"github.com/r3oof-900/darb/internal/eval/match"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// Options configure the access builder.
type Options struct {
	Partition string
	// Jewels are the crown jewels (classified resources).
	Jewels []*model.Resource
	// Assume holds context-key assumptions from darb.yaml (e.g.
	// aws:PrincipalOrgID) for principals in the input.
	Assume map[string][]string
	// Now is the scan time, the value of aws:CurrentTime and aws:EpochTime;
	// zero leaves them unknown (DESIGN.md §6.2).
	Now time.Time
	// Unoptimized turns off every shortcut of item 25 (the pruning of
	// dominated escalations, the prefilters, the context and service-trust
	// caches); for the equivalence test only: they must change no result.
	Unoptimized bool
}

// Note is a coverage note about something the graph could not analyse.
type Note struct {
	Kind    string // e.g. "protected-data-outside-input"
	Subject string
	Detail  string
}

// Result is the access graph and its notes.
type Result struct {
	Graph *graph.Graph
	Notes []Note
}

// Anonymous is the canonical identity of the anonymous principal.
const Anonymous = "anonymous"

// AnonymousID is the node ID of the anonymous principal.
func AnonymousID() model.ID { return model.NewID(model.KindAnonymous, Anonymous) }

type builder struct {
	inv        *model.Inventory
	opts       *Options
	g          *graph.Builder
	policies   map[model.ID][]*model.PolicyDocument
	boundaries map[model.ID]*model.PolicyDocument
	trusts     map[model.ID]*model.PolicyDocument
	roles      []*model.Principal
	// users: IAM users and the account root (item 4).
	users     []*model.Principal
	byARN     map[string]*model.Principal
	resources map[string]*model.Resource
	clusters  map[string]*model.Cluster
	accounts  map[string][]*model.ServiceAccount // cluster/namespace -> service accounts
	workloads map[string][]*model.Workload       // cluster/namespace -> workloads
	// minters: service accounts another account controls through RBAC;
	// selfMinters: accounts whose own RBAC lets them control themselves.
	minters map[model.ID]bool
	// rewritten: synthetic "role with any permission" principals, in the
	// order they were created (order).
	rewritten   map[model.ID]*model.Principal
	order       []*model.Principal
	selfMinters map[model.ID]eval.Verdict
	// rewrites: the resource policies each rewritten principal grants
	// itself, by resource ARN (rewritegrants.go).
	rewrites map[model.ID]map[string]*rewriteGrant
	// escalated: the grants an RBAC bind or escalate gives (item 22), each
	// with its synthetic subject; they join inv.RBAC in rbacGrants.
	escalated map[*model.RBACGrant]model.ID
	extraRBAC []*model.RBACGrant
	// plain: principals nothing names, which an unrestricted node gains
	// nothing from escalating to (dominated.go); nil: no pruning.
	plain map[string]bool
	// trusted: each role's trust for each compute service (passRole).
	trusted map[string]serviceTrusted
	// may, accountsOnly: the prefilters' caches (dominated.go).
	may          map[string]bool
	accountsOnly map[*model.PolicyDocument]bool
	contexts     map[string]*condition.Context
	notes        []Note
}

// Build derives the access graph from the inventory (DESIGN.md §7.2): each
// edge is a decision of the evaluator, kept when it is ALLOW or UNKNOWN.
func Build(inv *model.Inventory, opts *Options) *Result {
	if opts.Partition == "" {
		opts.Partition = "aws"
	}
	b := &builder{
		inv: inv, opts: opts, g: graph.NewBuilder(),
		policies: map[model.ID][]*model.PolicyDocument{}, boundaries: map[model.ID]*model.PolicyDocument{},
		trusts: map[model.ID]*model.PolicyDocument{}, byARN: map[string]*model.Principal{},
		resources: map[string]*model.Resource{}, clusters: map[string]*model.Cluster{},
		accounts: map[string][]*model.ServiceAccount{}, workloads: map[string][]*model.Workload{},
		minters: map[model.ID]bool{}, selfMinters: map[model.ID]eval.Verdict{}, rewritten: map[model.ID]*model.Principal{},
		escalated: map[*model.RBACGrant]model.ID{}, trusted: map[string]serviceTrusted{},
		may: map[string]bool{}, accountsOnly: map[*model.PolicyDocument]bool{}, contexts: map[string]*condition.Context{},
	}
	b.index()
	if !opts.Unoptimized {
		b.plain = plainPrincipals(inv)
	}
	b.accessKeys()
	b.rbacEscalations()
	b.kubernetes()
	b.exposures()
	b.mappings()
	b.minted()
	b.identities()
	b.rewriteResources()
	b.nodeRoles()
	b.reads()
	b.destroys()
	b.markAdmins()
	b.statements()
	return &Result{Graph: b.g.Build(), Notes: b.notes}
}

func (b *builder) index() {
	for _, p := range b.inv.Policies {
		b.policies[p.Target] = append(b.policies[p.Target], p.Doc)
	}
	for _, p := range b.inv.Boundaries {
		b.boundaries[p.Target] = p.Doc
	}
	for _, t := range b.inv.Trusts {
		b.trusts[t.Role()] = t.Policy()
	}
	for _, p := range b.inv.Principals {
		b.g.Node(p.ID(), p.Kind(), p.Identity())
		b.byARN[p.Identity()] = p
		if p.Kind() == model.KindIAMRole {
			b.roles = append(b.roles, p)
		}
		if p.Kind() == model.KindIAMUser || p.Kind() == model.KindAccountRoot {
			b.users = append(b.users, p)
		}
		if p.Kind() == model.KindAccountRoot {
			// No policy restricts the root but an SCP or an explicit Deny
			// (IAM User Guide › AWS account root user).
			b.policies[p.ID()] = []*model.PolicyDocument{allowAll()}
		}
	}
	for _, r := range b.inv.Resources {
		b.resources[r.ARN()] = r
	}
	for _, c := range b.inv.Clusters {
		b.clusters[c.Key()] = c
	}
	for _, sa := range b.inv.ServiceAccounts {
		b.g.Node(sa.ID, model.KindK8sServiceAcct, saIdentity(sa.Cluster, sa.Namespace, sa.Name))
		b.accounts[sa.Cluster+"/"+sa.Namespace] = append(b.accounts[sa.Cluster+"/"+sa.Namespace], sa)
	}
	for _, w := range b.inv.Workloads {
		b.g.Node(w.ID(), model.KindK8sWorkload, w.Identity())
		b.workloads[w.Cluster()+"/"+w.Namespace()] = append(b.workloads[w.Cluster()+"/"+w.Namespace()], w)
	}
}

func saIdentity(cluster, ns, name string) string {
	return model.K8sIdentity(cluster, ns, "ServiceAccount", name)
}

func saID(cluster, ns, name string) model.ID {
	return model.NewID(model.KindK8sServiceAcct, saIdentity(cluster, ns, name))
}

func (b *builder) node(id model.ID) graph.NodeID {
	n, _ := b.g.Lookup(id)
	return n
}

// edge adds an edge for an ALLOW or UNKNOWN decision.
func (b *builder) edge(from, to model.ID, kind graph.Kind, sub string, d *eval.Decision, extra func(*graph.Edge)) graph.EdgeID {
	e := &graph.Edge{
		From: b.node(from), To: b.node(to), Kind: kind, Sub: sub, For: graph.NoNode,
		Verdict: d.Verdict, Confidence: graph.High, Evidence: evidence(d),
	}
	if d.Verdict == eval.Unknown {
		e.Confidence, e.DenyOnly = graph.Low, d.DenyOnly
		if d.DenyOnly {
			e.Confidence = graph.Medium
		}
		for _, u := range d.Unresolved {
			e.Unresolved = append(e.Unresolved, graph.Unknown{Policy: u.PolicyID, Element: u.Element, Key: u.Key, Reason: u.Reason})
		}
	}
	if extra != nil {
		extra(e)
	}
	if e.Fixes == nil {
		e.Fixes = b.factFixes(e, factKind(e))
	}
	return b.g.Edge(e)
}

// factFixes: the one side of an edge that comes from facts, of the given
// fix kind; none for the identity side of a principal that can grant itself
// anything again.
func (b *builder) factFixes(e *graph.Edge, kind string) []graph.Fix {
	from, to := b.g.NodeOf(e.From), b.g.NodeOf(e.To)
	label := from.Identity
	switch e.Kind {
	case graph.Assumes:
		label = to.Identity + " trust policy"
	case graph.CanEscalate, graph.MapsTo, graph.NodeRole:
		if len(e.Evidence) > 0 {
			label = e.Evidence[0]
		}
	case graph.RunsAs, graph.CanRead, graph.CanDecrypt, graph.CanReadPlaintext, graph.ExposedTo, graph.Protects, graph.HoldsKey, graph.CanDestroy:
	}
	fixes := defaultFixes(e, label, kind)
	if e.Kind == graph.Assumes {
		for i := range fixes {
			fixes[i].Resource = to.Identity
		}
	}
	if unrestricted(from.Kind) {
		fixes = slices.DeleteFunc(fixes, func(f graph.Fix) bool { return f.Side == graph.SideIdentity })
	}
	return fixes
}

func grants(v eval.Verdict) bool { return v == eval.Allow || v == eval.Unknown }

func evidence(d *eval.Decision) []string {
	var out []string
	for i := range d.Contributing {
		s := &d.Contributing[i]
		label := s.Sid
		if label == "" {
			label = "#" + strconv.Itoa(s.Index)
		}
		out = append(out, s.Effect.String()+" "+s.PolicyID+" "+label)
	}
	return out
}

// session is the request principal of a role session, an IAM user (its
// access key or a console session) or the root; a synthetic principal
// requests as the principal it stands for.
func (b *builder) session(role *model.Principal) match.RequestPrincipal {
	if k := b.baseKind(role); k == model.KindIAMUser {
		return match.RequestPrincipal{Kind: match.KindIAMUser, ARN: role.Identity(), Account: role.Account()}
	} else if k == model.KindAccountRoot {
		return match.RequestPrincipal{Kind: match.KindAccountRoot, ARN: role.Identity(), Account: role.Account()}
	}
	name := role.Identity()[strings.LastIndex(role.Identity(), "/")+1:]
	return match.RequestPrincipal{
		Kind: match.KindAssumedRole, Account: role.Account(), SourceARN: role.Identity(),
		ARN: "arn:" + b.opts.Partition + ":sts::" + role.Account() + ":assumed-role/" + name + "/darb",
	}
}

// baseKind: the kind of the principal a (possibly synthetic) principal
// stands for.
func (b *builder) baseKind(p *model.Principal) model.NodeKind {
	if base, ok := b.byARN[p.Identity()]; ok {
		return base.Kind()
	}
	return p.Kind()
}

// credential: what the principal's requests are signed with.
func (b *builder) credential(p *model.Principal) eval.Credential {
	switch {
	case p == nil:
		return eval.NoCredential
	case p.Kind() == model.KindConsoleSession:
		return eval.ConsoleSession
	case b.baseKind(p) == model.KindIAMUser || b.baseKind(p) == model.KindAccountRoot:
		return eval.LongTerm
	}
	return eval.RoleSession
}

// unrestricted: a principal with no identity side to change (SCORING.md
// 4.2): it can grant itself anything, or nothing restricts it (the root).
func unrestricted(k model.NodeKind) bool {
	return k == model.KindIAMRoleAnyPermission || k == model.KindIAMUserAnyPermission || k == model.KindAccountRoot
}

// context is the request context of a role session (nil: an anonymous
// request): the keys the documentation decides or bounds for it (DESIGN.md
// §6.2, eval.DocumentedKeys), the principal keys AWS sets, the configured
// assumptions, and the extra keys given; every other key is unknown. A
// request whose extra keys name kms:ViaService is the service's forward
// access session.
func (b *builder) context(role *model.Principal, action, resource string, present map[string][]string) *condition.Context {
	// A context is read-only once built, and with no keys of the caller's
	// it depends on the resource only through its region (the documented
	// keys, eval.DocumentedKeys): one per principal, action and region
	// (item 25; contexts were most of the allocations). A key that depends
	// on the resource must come in present: when item 34 decides
	// aws:ResourceTag from the collected tags, it is passed there too, or
	// the cache would serve one resource's tags for another.
	key := ""
	if len(present) == 0 && !b.opts.Unoptimized {
		who := "anonymous"
		if role != nil {
			who = string(role.ID())
		}
		region := ""
		if a, err := arn.Parse(resource); err == nil {
			region = a.Region
		}
		key = who + "|" + action + "|" + region
		if c, ok := b.contexts[key]; ok {
			return c
		}
	}
	c := b.newContext(role, action, resource, present)
	if key != "" {
		b.contexts[key] = c
	}
	return c
}

func (b *builder) newContext(role *model.Principal, action, resource string, present map[string][]string) *condition.Context {
	facts := &eval.RequestFacts{Credential: b.credential(role), Action: action, Resource: resource, Now: b.opts.Now}
	if via := present["kms:ViaService"]; len(via) == 1 {
		service, _, _ := strings.Cut(via[0], ".")
		facts.Via = service + ".amazonaws.com"
	}
	documented, absent, choices := eval.DocumentedKeys(facts)
	in := &condition.Input{Default: condition.StateUnknown, Present: documented, Absent: absent, Choices: choices}
	for k, v := range b.opts.Assume {
		in.Present[k] = v
	}
	if role != nil {
		in.Present["aws:PrincipalArn"] = []string{role.Identity()}
		in.Present["aws:PrincipalAccount"] = []string{role.Account()}
	}
	for k, v := range present {
		in.Present[k] = v
	}
	return condition.NewContext(in)
}

func (b *builder) identitySet(p *model.Principal, resource []*model.PolicyDocument, required bool) *eval.PolicySet {
	return &eval.PolicySet{
		Identity: b.policies[p.ID()], Boundary: b.boundaries[p.ID()],
		Resource: resource, ResourcePolicyRequired: required,
	}
}
