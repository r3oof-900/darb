package rules

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/scoring"
)

// SourceOf returns where a node of the inventory is defined.
func SourceOf(inv *model.Inventory, id model.ID) model.SourceLocation {
	for _, w := range inv.Workloads {
		if w.ID() == id {
			return *w.Source()
		}
	}
	for _, r := range inv.Resources {
		if r.ID() == id {
			return *r.Source()
		}
	}
	for _, p := range inv.Principals {
		if p.ID() == id {
			return *p.Source()
		}
	}
	return model.SourceLocation{}
}

// Kind of rule.
const (
	KindPath    = "path"
	KindPosture = "posture"
)

// Reference is a documentation link of a rule.
type Reference struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Meta describes a rule (DESIGN.md §8).
type Meta struct {
	ID         string      `json:"id"`
	Version    string      `json:"version"` // semver
	Kind       string      `json:"kind"`
	Title      string      `json:"title"`
	Rationale  string      `json:"rationale"`
	Base       int         `json:"base,omitempty"` // posture base severity (SCORING.md §2)
	Techniques []string    `json:"attack_techniques"`
	References []Reference `json:"references"`
	// Fixtures that must make the rule fire and must not.
	Failing []string `json:"failing_fixtures"`
	Passing []string `json:"passing_fixtures"`
}

// Major returns the major version (the part of the version in fingerprints).
func (m *Meta) Major() string {
	for i, c := range m.Version {
		if c == '.' {
			return m.Version[:i]
		}
	}
	return m.Version
}

// Entry is an entry point of the graph.
type Entry struct {
	Reason   string
	Public   model.Tri
	Exposure int
	// Unknown: what is undecided about the entry itself; a path from it is
	// unconfirmed at its score (item 4: a user whose keys are not known).
	Unknown string
	// Evidence: what makes it an entry (its keys), added to every finding
	// from it; never part of the score.
	Evidence []string
	// Principal: a credential-leak entry's IAM user or root; the entry node
	// is its access keys (item 21). Findings name, locate and fingerprint
	// the principal, so suppressions and baselines from before item 21 hold.
	Principal model.ID
}

// Input is what every rule sees. Rules are pure functions of it.
type Input struct {
	Inventory *model.Inventory
	Graph     *graph.Graph
	Pairs     []paths.Pair
	Entries   map[graph.NodeID]Entry
	Jewels    map[graph.NodeID]*model.Resource
	Partition string
	// Cuts prices the cut of each path finding (paths.CutFor).
	Cuts *paths.Options
	// LikelyIntended: the edges of likely-intended pairs (item 9), which
	// the cut never takes; each finding through one names its pair.
	LikelyIntended map[graph.EdgeID]LikelyIntended
}

// LikelyIntended is a pair a bucket policy names exactly (item 9): likely
// intended, so its read is not cut; Declare are the workloads whose
// intended_access declaration in darb.yaml would confirm it.
type LikelyIntended struct {
	Principal string   `json:"principal"`
	Resource  string   `json:"resource"`
	Evidence  string   `json:"evidence"`
	Declare   []string `json:"declare"`
	// Cut: the finding's cut takes this pair's read (no cheaper cut was
	// left): it removes access the bucket policy grants explicitly.
	Cut bool `json:"cut"`
}

// EntryNode is the node a finding from entry n names: its principal for a
// credential-leak entry, n itself otherwise.
func (in *Input) EntryNode(n graph.NodeID) *graph.Node {
	if p := in.Entries[n].Principal; p != "" {
		if pn, ok := in.Graph.Lookup(p); ok {
			return in.Graph.Node(pn)
		}
	}
	return in.Graph.Node(n)
}

// Finding is one result of one rule.
type Finding struct {
	Rule    string `json:"rule"`
	Version string `json:"rule_version"`
	Kind    string `json:"kind"`
	Title   string `json:"title"`
	// Path findings.
	Entry string `json:"entry,omitempty"`
	Jewel string `json:"jewel,omitempty"`
	// JewelClassification: the jewel's classification; "unclassified" for
	// a data store no rule classifies (SCORING.md §1.2).
	JewelClassification string `json:"jewel_classification,omitempty"`
	// JewelClassifiedBy: what classified it ("tag:DataClass",
	// "config:crown_jewels.explicit", "heuristic:sa-token", ...).
	JewelClassifiedBy string         `json:"jewel_classified_by,omitempty"`
	EntryID           model.ID       `json:"-"`
	JewelID           model.ID       `json:"-"`
	Path              []string       `json:"path,omitempty"`
	PathEdges         []graph.EdgeID `json:"-"`
	// WorstCasePath: when a less certain path of the same rule scores
	// higher than the primary path (the best of the strongest status), that
	// path; the severity is its score (Phase 6 review).
	WorstCasePath []string `json:"worst_case_path,omitempty"`
	// Hops, WorstCaseHops: the same paths as edges with both ends, for the
	// path view of the HTML report.
	Hops          []Hop `json:"hops,omitempty"`
	WorstCaseHops []Hop `json:"worst_case_hops,omitempty"`
	// Branches: cut edges off the drawn path (and on to the jewel).
	Branches  [][]Hop `json:"branches,omitempty"`
	Paths     int     `json:"paths_found,omitempty"`
	Truncated bool    `json:"paths_truncated,omitempty"`
	// TruncatedDetail: when Truncated, the caps and how to raise them (item 18).
	TruncatedDetail string          `json:"paths_truncated_detail,omitempty"`
	Factors         scoring.Factors `json:"factors"`
	Confirmed       bool            `json:"confirmed"`
	// Status: StatusConfirmed, StatusConfirmedUnlessDenied or
	// StatusUnconfirmed (DESIGN.md 6.2); the severity is the worst case
	// whatever the status.
	Status     string `json:"status"`
	Confidence string `json:"confidence"`
	// Undecided: for an unconfirmed path, what would decide it (a context
	// key to assume, a value a plan resolves, a precondition to state).
	Undecided []string `json:"undecided,omitempty"`
	// Chokepoints: the cheapest fix (the weighted min cut).
	Chokepoints    []string       `json:"chokepoints,omitempty"`
	ChokepointIDs  []model.ID     `json:"-"`
	CutCost        int64          `json:"cut_cost,omitempty"`
	NoFix          bool           `json:"no_fix_within_constraints,omitempty"`
	Alternative    []string       `json:"alternative_fix,omitempty"`
	ChokepointEdge []graph.EdgeID `json:"-"`
	// SharedEdges: other edges the cut's changes break (paths.Result.Shared).
	SharedEdges []graph.EdgeID `json:"-"`
	// Fix: the side of each chokepoint edge the cut chose, its cheapest fix;
	// OtherSideFix: the other sides that also break that edge, dearer
	// (SCORING.md §4).
	Fix          []FixStep `json:"fix,omitempty"`
	OtherSideFix []FixStep `json:"other_side_fix,omitempty"`
	// AlternativeDetail: the cheapest fix of each alternative_fix edge.
	AlternativeDetail []FixStep `json:"alternative_fix_detail,omitempty"`
	// AlternativeCost (item 45): what the alternative costs, its steps' sum.
	AlternativeCost int64 `json:"alternative_cost,omitempty"`
	// AlternativeEdge, AlternativeFix: the alternative's ways (checks).
	AlternativeEdge []graph.EdgeID `json:"-"`
	AlternativeFix  []int          `json:"-"`
	// SharedFix: resources one change to whose policy breaks two or more
	// chokepoint edges.
	SharedFix []string `json:"shared_fix_possible,omitempty"`
	// ChokepointFix: for each ChokepointEdge, the index of the fix the cut
	// chose in its Fixes (what remediation changes).
	ChokepointFix []int `json:"-"`
	// AlsoFixes: the path findings of other rules this cut also fixes;
	// Uncuttable: underlying edges of a cut derived read no change breaks;
	// RemediationStatus: "complete", or "partial_pending_resolution" when
	// the cut has a resolve step (SCORING.md §4.1, §4.3).
	AlsoFixes  []FindingRef     `json:"also_fixes"`
	Uncuttable []UncuttableEdge `json:"uncuttable"`
	// LikelyIntended: the likely-intended pairs on the finding's paths,
	// which its cut does not take (item 9).
	LikelyIntended []LikelyIntended `json:"likely_intended,omitempty"`
	// CutIncomplete: the cut leaves a path (a darb bug, item 32): its fix
	// is not to be trusted.
	CutIncomplete bool `json:"cut_incomplete,omitempty"`
	// CutRedundant (item 42): changes of the cut it holds without; none,
	// by construction (a check, as CutIncomplete is).
	CutRedundant      []string `json:"-"`
	RemediationStatus string   `json:"remediation_status,omitempty"`
	// Posture findings.
	Resource   string   `json:"resource,omitempty"`
	ResourceID model.ID `json:"-"`
	// Both.
	// Location: where to look — the entry workload of a path (the jewel for
	// a public path), the resource of a posture finding.
	Location     model.SourceLocation `json:"-"`
	DefaultsUsed []string             `json:"defaults_used"`
	Evidence     []string             `json:"evidence,omitempty"`
	Fingerprint  string               `json:"fingerprint"`
	// Where: where the problem is written, for the rules that say it
	// (DARB-POST-001); it changes neither the score nor the fingerprint.
	Where *Where `json:"-"`
}

// CutFinite reports whether the finding has a cut.
func (f *Finding) CutFinite() bool { return len(f.ChokepointEdge) > 0 && !f.NoFix }

// FixStep is one change that breaks one edge, or (resolve) the unknown to
// decide first.
type FixStep struct {
	Edge string `json:"edge"`
	// Edges (item 43): every edge of the finding the change breaks, when
	// more than one (Edge is the first); its cost counts once.
	Edges []string `json:"edges,omitempty"`
	Side  string   `json:"side"`
	// Kind: "narrow" (make a broad grant specific), "revoke" (remove an
	// explicit grant, or detach an AWS managed policy; confirm it is not
	// needed) or "resolve" (decide an unknown: no change), SCORING.md §4.1.
	Kind   string `json:"fix_kind"`
	Policy string `json:"policy"`
	Cost   int64  `json:"cost"`
	// Resolve: the command that decides a resolve step.
	Resolve string `json:"resolve,omitempty"`
	// Requires (item 41): the step holds only together with these removals
	// (the principal's rewrite of the same resource policy).
	Requires []Requirement `json:"requires,omitempty"`
}

// Requirement lists the actions to remove from From on On; Unknown: the
// rewrite is undecided, resolve it first.
type Requirement struct {
	Remove  []string `json:"remove"`
	From    string   `json:"from"`
	On      string   `json:"on"`
	Unknown bool     `json:"unknown"`
}

// Hop is one edge of a path: its kind, both ends (identity and node kind),
// and whether the finding's cut breaks it (HopCut, HopResolve or "").
type Hop struct {
	Kind     string `json:"kind"`
	From     string `json:"from"`
	To       string `json:"to"`
	FromKind string `json:"from_kind"`
	ToKind   string `json:"to_kind"`
	Cut      string `json:"cut,omitempty"`
	// Parts: what a derived read stands for (the read, the decrypt, the
	// key protecting the data), each with its own mark.
	Parts []Hop `json:"parts,omitempty"`
}

// How a hop is cut.
const (
	HopCut     = "cut"
	HopResolve = "resolve"
)

// FindingRef names a path finding by rule, entry and jewel.
type FindingRef struct {
	Rule  string `json:"rule"`
	Entry string `json:"entry"`
	Jewel string `json:"jewel"`
}

// UncuttableEdge is an underlying edge no single change breaks.
type UncuttableEdge struct {
	Edge   string `json:"edge"`
	Reason string `json:"reason"`
}

// Remediation statuses.
const (
	RemediationComplete = "complete"
	RemediationPending  = "partial_pending_resolution"
)

// Rule is a rule: metadata plus a pure evaluation.
type Rule interface {
	Meta() Meta
	Evaluate(in *Input) []Finding
}

// ErrDuplicateRule is returned when two rules share an ID.
var ErrDuplicateRule = errors.New("rules: duplicate rule ID")

// Registry is an explicit, immutable set of rules (no package-level state).
type Registry struct {
	rules []Rule
}

// NewRegistry builds a registry; rule IDs must be unique.
func NewRegistry(rs ...Rule) (*Registry, error) {
	seen := map[string]bool{}
	for _, r := range rs {
		id := r.Meta().ID
		if seen[id] {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateRule, id)
		}
		seen[id] = true
	}
	sorted := slices.Clone(rs)
	slices.SortFunc(sorted, func(a, b Rule) int { return cmp.Compare(a.Meta().ID, b.Meta().ID) })
	return &Registry{rules: sorted}, nil
}

// Rules returns the rules, sorted by ID.
func (r *Registry) Rules() []Rule { return slices.Clone(r.rules) }

// Get returns a rule by ID.
func (r *Registry) Get(id string) (Rule, bool) {
	for _, rule := range r.rules {
		if rule.Meta().ID == id {
			return rule, true
		}
	}
	return nil, false
}

// Evaluate runs every rule and returns the findings in a deterministic order.
func (r *Registry) Evaluate(in *Input) []Finding {
	var out []Finding
	for _, rule := range r.rules {
		m := rule.Meta()
		fs := rule.Evaluate(in)
		for i := range fs {
			f := &fs[i]
			f.Rule, f.Version, f.Kind, f.Title = m.ID, m.Version, m.Kind, m.Title
			if f.DefaultsUsed == nil {
				f.DefaultsUsed = []string{}
			}
		}
		out = append(out, fs...)
	}
	slices.SortFunc(out, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Entry, b.Entry), cmp.Compare(a.Jewel, b.Jewel), cmp.Compare(a.Resource, b.Resource))
	})
	return out
}

// Finding statuses (DESIGN.md 6.2).
const (
	// StatusConfirmed: no UNKNOWN decides the finding.
	StatusConfirmed = "confirmed"
	// StatusConfirmedUnlessDenied: the only UNKNOWNs are possible Denies.
	StatusConfirmedUnlessDenied = "confirmed_unless_denied"
	// StatusUnconfirmed: the finding needs an unknown allow, an UNKNOWN
	// precondition or an UNKNOWN fact to hold.
	StatusUnconfirmed = "unconfirmed"
)

// Weaker returns the less certain of two statuses.
func Weaker(a, b string) string {
	rank := func(s string) int {
		switch s {
		case StatusConfirmed:
			return 0
		case StatusConfirmedUnlessDenied:
			return 1
		}
		return 2
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}
