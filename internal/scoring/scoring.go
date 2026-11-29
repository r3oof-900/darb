package scoring

import (
	"math/bits"
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// Integer fixed point in per-mille (docs/SCORING.md): a ⊗ b = a * b / 1000,
// floor, after every multiplication, so scores are identical everywhere.

// Mul is a ⊗ b.
func Mul(a, b int) int { return a * b / 1000 }

// Factors are a path finding's score and every factor behind it.
type Factors struct {
	Exposure       int    `json:"exposure"`
	Hops           int    `json:"hops"`
	Preconditions  int    `json:"preconditions"`
	Confidence     int    `json:"confidence"`
	Likelihood     int    `json:"likelihood"`
	Classification int    `json:"classification"`
	BlastRadius    int    `json:"blast_radius"`
	Impact         int    `json:"impact"`
	Score          int    `json:"score"`
	Severity       string `json:"severity"`
	// Floor (item 26): the administrator whose takeover raised the score to
	// AdminFloor ("" when the formula stands); the finding's evidence
	// names it, the report's factors do not.
	Floor string `json:"-"`
}

// AdminFloor is the least score of a path that takes over an
// administrator (SCORING.md 1.5): high. An entry inside the cluster weighs
// 400, so no formula could make such a takeover high.
const AdminFloor = 450

// TakesOver names the administrator a path takes over: one it passes
// through, or one whose credential it reads (a node on the path that
// CAN_ESCALATE[sa-token] leads from to an administrator: the legacy token
// of a cluster-admin service account); "" when none.
func TakesOver(g *graph.Graph, path []graph.EdgeID) string {
	for _, id := range path {
		to := g.Edge(id).To
		if a := g.Node(to).Admin; a != "" {
			return a
		}
		for _, out := range g.Out(to) {
			if e := g.Edge(out); e.Kind == graph.CanEscalate && e.Sub == "sa-token" && g.Node(e.To).Admin != "" {
				return g.Node(e.To).Admin
			}
		}
	}
	return ""
}

// Hops is 1000 for one edge, then x 900 per extra edge.
func Hops(edges int) int {
	h := 1000
	for i := 1; i < edges; i++ {
		h = Mul(h, 900)
	}
	return h
}

// ConfidenceWeight is high 1000, medium 700, low 400.
func ConfidenceWeight(c graph.Confidence) int {
	switch c {
	case graph.High:
		return 1000
	case graph.Medium:
		return 700
	case graph.Low:
	}
	return 400
}

// PreconditionWeight is 900 when known satisfied, 500 when unknown.
// An UNKNOWN precondition counts as satisfied: the score is the worst case
// (SCORING.md 1).
func PreconditionWeight(_ *graph.Precondition) int {
	return 900
}

// Exposure of an entry point (classify.EntryPoint reason and publicness).
// An exposure whose publicness is unknown is weighted as public: an unknown
// is never scored as the safer case.
func Exposure(reason string, public model.Tri) int {
	switch {
	case reason == "anonymous":
		return 1000
	case reason == "credential-leak":
		return 700 // an IAM user's (or the root's) access key (SCORING.md 1.1, item 4)
	case !strings.HasPrefix(reason, "exposed:"):
		return 400 // assume-compromised
	case strings.HasSuffix(reason, "NodePort"):
		return 800
	case public == model.False:
		return 500 // internal load balancer
	}
	return 1000
}

// Classification weight of a crown jewel.
func Classification(class string) int {
	switch strings.ToLower(class) {
	case "secret", "pci", "phi":
		return 1000
	case "pii":
		return 900
	case "confidential":
		return 700
	case "internal", "unclassified":
		return 400
	case "public":
		return 100 // tagged public: its owner says it holds nothing to protect (item 7)
	}
	return 600 // tagged sensitive (default heuristic)
}

// BlastRadius is 1000 + 100 x floor(log2 N), capped at 1500.
func BlastRadius(jewels int) int {
	if jewels < 1 {
		jewels = 1
	}
	return min(1500, 1000+100*(bits.Len(uint(jewels))-1))
}

// Severity band of a score.
func Severity(score int) string {
	switch {
	case score >= 700:
		return "critical"
	case score >= 450:
		return "high"
	case score >= 250:
		return "medium"
	case score >= 100:
		return "low"
	}
	return "info"
}

// Path scores a path finding.
func Path(g *graph.Graph, path []graph.EdgeID, exposure, classification, jewelsFromEntry int) Factors {
	hops := len(path)
	for _, id := range path {
		e := g.Edge(id)
		if e.Kind == graph.ExposedTo {
			// The exposure is the factor, not a hop; its weight is the edge's
			// (an internet-facing load balancer, a NodePort).
			hops--
			exposure = Exposure("exposed:"+e.Sub, publicOf(e))
		}
		if e.Kind == graph.HoldsKey {
			hops-- // the leaked key is the entry's exposure (700), not a hop (item 21)
		}
	}
	f := Factors{Exposure: exposure, Hops: Hops(hops), Preconditions: 1000, Confidence: 1000}
	conf := graph.High
	for _, id := range path {
		e := g.Edge(id)
		if e.Precondition != nil {
			f.Preconditions = Mul(f.Preconditions, PreconditionWeight(e.Precondition))
		}
		conf = min(conf, e.Confidence)
	}
	// Confidence is reported, never multiplied: doubt lowers the confidence,
	// not the score (SCORING.md 1, Phase 6 review).
	f.Confidence = ConfidenceWeight(conf)
	f.Likelihood = Mul(Mul(f.Exposure, f.Hops), f.Preconditions)
	f.Classification = classification
	f.BlastRadius = BlastRadius(jewelsFromEntry)
	f.Impact = min(1000, Mul(f.Classification, f.BlastRadius))
	f.Score = Mul(f.Likelihood, f.Impact)
	if who := TakesOver(g, path); who != "" && f.Score < AdminFloor {
		f.Score, f.Floor = AdminFloor, who // max(formula, 450): never lowers a score
	}
	f.Severity = Severity(f.Score)
	return f
}

// publicOf: an EXPOSED_TO edge is ALLOW for a public exposure, UNKNOWN for a
// possibly public one.
func publicOf(e *graph.Edge) model.Tri {
	if e.Verdict == eval.Allow {
		return model.True
	}
	return model.Unknown
}

// Base severities of posture rules.
const (
	BaseCritical = 850
	BaseHigh     = 600
	BaseMedium   = 350
	BaseLow      = 150
)

// Posture scores a posture finding: base ⊗ confidence.
func Posture(base int, c graph.Confidence) (score int, severity string) {
	score = Mul(base, ConfidenceWeight(c))
	return score, Severity(score)
}

// FixCost is the cost of removing an edge from one side (SCORING.md §4):
// narrowing an identity policy is cheap (it affects one principal), a
// resource policy or trust policy affects everyone who uses the resource,
// and changing a workload's identity is very expensive. On a policy side
// (identity, resource, trust) revoking an explicit grant costs 2 more than
// narrowing a broad one: the explicit grant is evidence of intent. Fact
// sides have a fixed cost. -1: no such fix.
func FixCost(kind graph.Kind, sub, side, fixKind string) int64 {
	revoke := int64(0)
	if fixKind == graph.FixRevoke {
		revoke = RevokeExtra
	}
	switch side {
	case graph.SideIdentity:
		if kind == graph.CanEscalate {
			return 2 + revoke // remove the escalation permission
		}
		return 1 + revoke // narrow Resource (or add a condition)
	case graph.SideResource:
		return 2 + revoke // bucket policy or key policy
	case graph.SideTrust:
		return 5 + revoke // tighten the trust: sub, aud, principal, ExternalId
	case graph.SideWorkload:
		return workloadCost(kind, sub, fixKind)
	case graph.SideRBAC:
		return 5
	case graph.SideMapping:
		return 8
	case graph.SideNode:
		if fixKind == graph.FixRevoke {
			return 5 // turn the metadata endpoint off (a hostNetwork pod ignores the hop limit)
		}
		return 3 // IMDSv2 required, hop limit 1
	case graph.SideExposure:
		return 20 // remove the exposure: every client of the endpoint is affected
	case graph.SideCredential:
		if sub == SubRoot {
			return 1 // the root should have no access key at all (IAM User Guide › root user best practices)
		}
		// Above MAPS_TO's 8: with the closest-to-entry tie rule a key cut
		// at 8 would beat a mapping fix of 8; and every policy fix (2-7)
		// is cheaper. Deactivating a key stops whatever uses it (item 21).
		return 9
	}
	return -1
}

// workloadCost: the fixed costs of a workload side.
func workloadCost(kind graph.Kind, sub, fixKind string) int64 {
	switch {
	case kind == graph.RunsAs && sub == "k8s-token":
		if fixKind == graph.FixRevoke {
			return 5 // automountServiceAccountToken: false, taking away the RBAC rights the path uses
		}
		return 3
	case kind == graph.NodeRole:
		return 5 // remove hostNetwork
	case kind == graph.CanReadPlaintext && sub == graph.SubMount:
		return 5 // stop naming the Secret in the pod spec: it removes what the pod was written to use
	}
	return 100 // change the workload's identity
}

// LikelySurcharge is added to each side of a likely-intended read (a
// bucket policy names the principal exactly, item 9): above every other
// side (the dearest, an exposure, is 20), below RUNS_AS (100), so the cut
// takes the route into the principal when it can, and the read, with a
// note, when only a change of the workload's identity is left.
const LikelySurcharge = 90

// SubRoot is the HOLDS_KEY sub of the root's access keys ("user" for an
// IAM user's).
const SubRoot = "root"

// RevokeExtra is what revoking an explicit grant costs over narrowing.
const RevokeExtra = 2
