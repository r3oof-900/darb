package classify

import (
	"cmp"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/model"
)

// Rules decide what is a crown jewel (docs/DESIGN.md section 5).
type Rules struct {
	TagKeys   []string          // e.g. DataClass (case-insensitive)
	TagValues []string          // e.g. pii, pci, phi, secret (case-insensitive)
	Explicit  map[string]string // ARN (or K8s identity) -> classification
	// IgnoreUnclassified: a data store no rule classifies is no jewel
	// (crown_jewels.unclassified: ignore); by default it is one, of
	// classification Unclassified.
	IgnoreUnclassified bool
}

// Unclassified is the classification of a data store that no rule
// classifies (SCORING.md §1.2): a crown jewel all the same, since a store
// nobody tagged may hold anything; the report names each one.
const Unclassified = model.ClassUnclassified

// ByDefault is the rule that marks a store Unclassified.
const ByDefault = "default:unclassified"

// DataStore says whether a resource holds data and becomes an Unclassified
// jewel when nothing classifies it: an S3 bucket, a Secrets Manager secret,
// an SSM parameter that is a SecureString (or whose type is unknown: the
// worst case), a Kubernetes Secret. A KMS key protects data and holds none:
// it is a jewel only when classified.
func DataStore(r *model.Resource) bool {
	if r.Kind() == model.KindSSMParameter {
		return r.Encryption().Type != "none"
	}
	return r.Kind() == model.KindS3Bucket || r.Kind() == model.KindSecret || r.Kind() == model.KindK8sSecret
}

// jewelKinds are the kinds that hold data.
func jewelKind(k model.NodeKind) bool {
	return k == model.KindS3Bucket || k == model.KindSecret || k == model.KindSSMParameter ||
		k == model.KindK8sSecret || k == model.KindKMSKey
}

// CrownJewels returns the resources with their classification applied:
// explicit configuration first, then data-classification tags, then the
// default heuristic (a data resource tagged "sensitive"). Each records which
// rule marked it.
func CrownJewels(resources []*model.Resource, rules *Rules) []*model.Resource {
	out := make([]*model.Resource, 0, len(resources))
	for _, r := range resources {
		class, by := classifyOne(r, rules)
		if class != "" {
			r = r.WithClassification(class, by)
		}
		out = append(out, r)
	}
	return out
}

func classifyOne(r *model.Resource, rules *Rules) (class, by string) {
	if c, ok := rules.Explicit[r.ARN()]; ok {
		if known, mapped := ClassOf(c); mapped {
			c = known // an explicit "Restricted-PII" is pii too (item 7)
		}
		return c, "config:crown_jewels.explicit"
	}
	if !jewelKind(r.Kind()) {
		return "", ""
	}
	for _, t := range r.Tags() {
		if !containsFold(rules.TagKeys, t.Key) {
			continue
		}
		if class, ok := tagClass(t.Value, rules.TagValues); ok {
			return class, "tag:" + t.Key
		}
	}
	for _, t := range r.Tags() {
		if strings.EqualFold(t.Value, "sensitive") || (strings.EqualFold(t.Key, "sensitive") && strings.EqualFold(t.Value, "true")) {
			return "sensitive", "heuristic:tagged-sensitive"
		}
	}
	if !rules.IgnoreUnclassified && DataStore(r) {
		return Unclassified, ByDefault
	}
	return "", ""
}

func containsFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, s) })
}

// EntryPoint is a workload an attacker can start from.
type EntryPoint struct {
	Workload model.ID  // the entry node: a workload, or an IAM user or root (credential-leak)
	Reason   string    // "exposed:Service/LoadBalancer", "assume-compromised", "credential-leak"
	Public   model.Tri // for exposures; Unknown for assume-compromised
	// Unknown: what is undecided about the entry itself (a user whose
	// credential state is not in the input); "" when nothing is.
	Unknown string
	// Evidence: what makes it an entry (a credential-leak entry's keys).
	Evidence []string
	// Principal: a credential-leak entry's IAM user or root. Workload is
	// then its access-keys node (model.AccessKeysID, item 21); findings
	// name, locate and fingerprint the principal.
	Principal model.ID
}

// CredentialLeak is the entry reason of an IAM user (or the root) with an
// active access key, or whose keys are not in the input (item 4).
const CredentialLeak = "credential-leak" //nolint:gosec // G101: an entry reason, not a credential.

// EntryPoints returns every exposed workload, plus every workload when the
// "assume any pod compromised" threat model is on (the default).
func EntryPoints(inv *model.Inventory, assumeCompromised bool) []EntryPoint {
	var out []EntryPoint
	exposed := map[model.ID]bool{}
	for _, e := range inv.Exposures {
		out = append(out, EntryPoint{Workload: e.Workload(), Reason: "exposed:" + e.Via(), Public: e.Public()})
		exposed[e.Workload()] = true
	}
	if assumeCompromised {
		for _, w := range inv.Workloads {
			if !exposed[w.ID()] {
				out = append(out, EntryPoint{Workload: w.ID(), Reason: "assume-compromised", Public: model.Unknown})
			}
		}
	}
	out = append(out, credentialEntries(inv)...)
	// A credential-leak entry sorts by its principal (item 21: as before
	// its access keys were a node of their own).
	key := func(e EntryPoint) string { return string(cmp.Or(e.Principal, e.Workload)) }
	slices.SortFunc(out, func(a, b EntryPoint) int {
		return cmp.Or(strings.Compare(key(a), key(b)), strings.Compare(a.Reason, b.Reason))
	})
	return slices.CompactFunc(out, func(a, b EntryPoint) bool {
		return a.Workload == b.Workload && a.Reason == b.Reason && a.Public == b.Public && a.Unknown == b.Unknown
	})
}

// credentialEntries: every IAM user, and the root, with an active access
// key; a user whose keys are not in the input is an entry too, at the same
// exposure, unconfirmed (DESIGN.md §5, item 4). An inactive key, or none,
// is no entry.
func credentialEntries(inv *model.Inventory) []EntryPoint {
	var out []EntryPoint
	for _, c := range inv.Credentials {
		keys := model.AccessKeysID(c.Principal)
		if a := c.ActiveKey(); a == model.True {
			out = append(out, EntryPoint{Workload: keys, Principal: c.Principal, Reason: CredentialLeak, Public: model.True, Evidence: c.Evidence()})
		} else if a == model.Unknown {
			out = append(out, EntryPoint{
				Workload: keys, Principal: c.Principal, Reason: CredentialLeak, Public: model.Unknown,
				Unknown: "credential state of the user is unknown: iam:GetCredentialReport and iam:ListAccessKeys are not in the input",
			})
		}
	}
	return out
}

// ByTokenHeuristic is the classified_by of a token Secret the heuristic
// classified (item 15).
const ByTokenHeuristic = "heuristic:sa-token" //nolint:gosec // G101: a classification source, not a credential.

// TokenSecrets classifies secret every Kubernetes Secret holding the
// legacy token of a privileged service account: one with an RBAC grant
// (directly, or through a group every service account of its namespace is
// in) that controls service accounts or is cluster-admin (DESIGN.md §5,
// item 15). It runs after CrownJewels: an explicit or a tag classification
// is kept (returned in kept, for a note); the heuristic replaces "tagged
// sensitive" and unclassified.
func TokenSecrets(inv *model.Inventory) (out, kept []*model.Resource) {
	out = make([]*model.Resource, 0, len(inv.Resources))
	for _, r := range inv.Resources {
		t, ok := r.Token()
		if !ok || !privileged(inv, r, t) {
			out = append(out, r)
			continue
		}
		_, by := r.Classification()
		if strings.HasPrefix(by, "config:") || strings.HasPrefix(by, "tag:") {
			kept = append(kept, r)
			out = append(out, r)
			continue
		}
		out = append(out, r.WithClassification("secret", ByTokenHeuristic))
	}
	return out, kept
}

func privileged(inv *model.Inventory, secret *model.Resource, t model.ServiceAccountToken) bool {
	cluster, ns, ok := secretScope(secret)
	if !ok {
		return false
	}
	for _, g := range inv.RBAC {
		if g.Unresolved == "" && model.GrantCovers(g, cluster, ns, t.Account) && (g.Namespace == "" || g.Namespace == ns) &&
			(model.ControlsServiceAccounts(g.Rules) || model.ClusterAdmin(g.Rules)) {
			return true
		}
	}
	return false
}

// secretScope: the cluster key and namespace of a Kubernetes Secret, from
// the service accounts of the inventory (a Secret's identity is
// k8s:{cluster}/{namespace}/Secret/{name}).
func secretScope(secret *model.Resource) (cluster, ns string, ok bool) {
	rest, found := strings.CutPrefix(secret.ARN(), "k8s:")
	if !found {
		return "", "", false
	}
	i := strings.LastIndex(rest, "/Secret/")
	if i < 0 {
		return "", "", false
	}
	head := rest[:i]
	j := strings.LastIndex(head, "/")
	if j < 0 {
		return "", "", false
	}
	return head[:j], head[j+1:], true
}

// MappedTags lists, for a note, each classification tag value that a jewel
// took as another class ("DataClass=Restricted-PII -> pii"), sorted.
func MappedTags(jewels []*model.Resource) []string {
	var out []string
	for _, r := range jewels {
		class, by := r.Classification()
		key, ok := strings.CutPrefix(by, "tag:")
		if !ok {
			continue
		}
		for _, t := range r.Tags() {
			if strings.EqualFold(t.Key, key) && !strings.EqualFold(t.Value, class) {
				out = append(out, t.Key+"="+t.Value+" -> "+class)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
