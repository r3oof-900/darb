package posture

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// JewelDestroyable is the rule ID of catalog 2.4.0's data destruction rule.
const JewelDestroyable = "DARB-POST-014"

func destroyRule() rules.Rule {
	return &rule{
		metaV(JewelDestroyable, "1.1.0", "An entry point can delete crown-jewel data",
			"A principal an entry point reaches may delete the data (s3:DeleteObject on every object, secretsmanager:DeleteSecret, ssm:DeleteParameter): a compromise of the entry destroys the data, the ransomware case, even without reading it. Without S3 Versioning or Object Lock the deleted objects cannot be recovered. Weighted (rule 1.1.0, SCORING.md 2.1): a decided delete is scored with the path formula over the fewest-edge walk from the best entry to a destroyer, at the jewel's classification, never below high 600.",
			scoring.BaseHigh, []string{"T1485"},
			[]rules.Reference{
				ref("Amazon S3 › Protecting data from accidental deletion (Versioning, Object Lock)", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html"),
				ref("IAM › Security best practices: apply least-privilege permissions", "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"),
			},
			[]string{"22_direct_and_escalation/vulnerable", "29_credential_leak/root_key"}, []string{"01_classic/vulnerable", "24_unclassified_bucket/fixed"}),
		graph.High, destroyable,
	}
}

// destroyable: one hit per crown jewel with a CAN_DESTROY from a principal
// an entry point reaches; the evidence names each destroyer, what it may
// do, and the entries that reach it.
func destroyable(in *rules.Input) []hit {
	reach := reachedFrom(in)
	w := walksOf(in)
	byJewel := map[graph.NodeID][]graph.EdgeID{}
	for id := range in.Graph.NumEdges() {
		if e := in.Graph.Edge(graph.EdgeID(id)); e.Kind == graph.CanDestroy {
			byJewel[e.To] = append(byJewel[e.To], graph.EdgeID(id))
		}
	}
	var out []hit
	for n, jewel := range in.Jewels {
		ev, entries, decided := destroyers(in.Graph, byJewel[n], reach)
		if len(ev) == 0 {
			continue
		}
		for _, r := range entries {
			ev = append(ev, "reachable_from: "+r)
		}
		h := hit{
			resource: jewel.ARN(), id: jewel.ID(), location: *jewel.Source(), evidence: ev,
			where: &rules.Where{Resource: jewel.ARN(), Reach: entries},
		}
		if !decided {
			// Only an unknown allow grants the delete (a policy the input
			// lacks): medium, a lead to check, not a confirmed exposure. An
			// unknown Deny never lowers a decided one (DESIGN.md 6.2).
			h.base = scoring.BaseMedium
		} else {
			// Decided: weighted from the destroyers an entry reaches, at the
			// jewel's classification (SCORING.md 2.1).
			class, _ := jewel.Classification()
			var from []graph.NodeID
			for _, id := range byJewel[n] {
				if e := in.Graph.Edge(id); len(reach[e.From]) > 0 && !slices.Contains(from, e.From) {
					from = append(from, e.From)
				}
			}
			weighHit(in, w, &h, from, scoring.Classification(class), scoring.BaseHigh)
		}
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b hit) int { return strings.Compare(a.resource, b.resource) })
	return out
}

// destroyers: one sorted line per reached destroyer of a jewel, the sorted
// entries that reach them, and whether one is decided (an Allow, or an
// UNKNOWN that only an unknown Deny may refuse).
func destroyers(g *graph.Graph, ids []graph.EdgeID, reach map[graph.NodeID][]string) (ev, entries []string, decided bool) {
	for _, id := range ids {
		e := g.Edge(id)
		if len(reach[e.From]) == 0 {
			continue
		}
		line := destroyerName(g.Node(e.From)) + " " + e.Evidence[0]
		switch {
		case e.Verdict == eval.Allow:
			decided = true
		case e.DenyOnly:
			decided = true
			line += " (unless an unknown Deny refuses it)"
		default:
			line += " (unknown: a condition or policy the input does not decide)"
		}
		if !slices.Contains(ev, line) {
			ev = append(ev, line)
		}
		for _, r := range reach[e.From] {
			if !slices.Contains(entries, r) {
				entries = append(entries, r)
			}
		}
	}
	slices.Sort(ev)
	slices.Sort(entries)
	return ev, entries, decided
}

// destroyerName: a real principal's identity; a synthetic one is the
// identity after an escalation (its policy rewritten, a key minted).
func destroyerName(n *graph.Node) string {
	if n.Kind == model.KindIAMRole || n.Kind == model.KindIAMUser || n.Kind == model.KindAccountRoot {
		return n.Identity
	}
	return n.Identity + " (after an escalation)"
}
