package app

import (
	"slices"
	"strconv"

	"github.com/r3oof-900/darb/internal/access"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

// likelyIntended (item 9): a bucket policy Allow that names a role or user
// by its exact ARN (not "*", not an account) with an action covering
// s3:GetObject on the bucket's objects marks the pair (principal, bucket)
// likely intended. Its derived read and the edges under it are not cut, as
// for declared intended access; the findings through them name the pair
// and the darb.yaml declaration that would confirm it: the workloads whose
// own role (IRSA, Pod Identity) the principal is. The real-account test
// proposed removing a role's access to the key although the bucket policy
// and the key policy named it. A key policy naming a principal does not
// mark a pair: one key serves many stores.
func likelyIntended(g *graph.Graph, inv *model.Inventory) map[graph.EdgeID]rules.LikelyIntended {
	principals := map[string]model.ID{}
	for _, p := range inv.Principals {
		if p.Kind() == model.KindIAMRole || p.Kind() == model.KindIAMUser {
			principals[p.Identity()] = p.ID()
		}
	}
	out := map[graph.EdgeID]rules.LikelyIntended{}
	for _, ap := range inv.Policies {
		bucket := bucketOf(inv, ap.Target)
		if bucket == nil || ap.Doc.Kind() != model.PolicyResource {
			continue
		}
		for _, st := range ap.Doc.Statements() {
			for _, who := range access.ExactReaders(st, bucket.ARN()) {
				markRead(g, principals[who], bucket.ID(), &rules.LikelyIntended{
					Principal: who, Resource: bucket.ARN(), Declare: ownWorkloads(inv, who),
					Evidence: "the bucket policy " + ap.Doc.ID() + " names " + who + " (statement " + statementName(st) + ")",
				}, out)
			}
		}
	}
	return out
}

// markRead marks the principal's derived read of the bucket, and the edges
// under it, as the likely-intended pair li.
func markRead(g *graph.Graph, principal, bucket model.ID, li *rules.LikelyIntended, out map[graph.EdgeID]rules.LikelyIntended) {
	pn, ok := g.Lookup(principal)
	jn, ok2 := g.Lookup(bucket)
	if !ok || !ok2 {
		return
	}
	for _, id := range g.Out(pn) {
		if e := g.Edge(id); e.Kind == graph.CanReadPlaintext && e.To == jn {
			out[id] = *li
			for _, u := range e.Under {
				out[u] = *li
			}
		}
	}
}

func bucketOf(inv *model.Inventory, id model.ID) *model.Resource {
	for _, r := range inv.Resources {
		if r.ID() == id && r.Kind() == model.KindS3Bucket {
			return r
		}
	}
	return nil
}

// ownWorkloads: the workloads whose service account's own role is the
// principal (IRSA annotation or Pod Identity association), sorted.
func ownWorkloads(inv *model.Inventory, roleARN string) []string {
	own := map[string]bool{}
	for _, sa := range inv.ServiceAccounts {
		if sa.RoleARN == roleARN {
			own[sa.Cluster+"/"+sa.Namespace+"/"+sa.Name] = true
		}
	}
	for _, a := range inv.PodIdentity {
		if a.RoleARN == roleARN {
			own[a.Cluster+"/"+a.Namespace+"/"+a.ServiceAccount] = true
		}
	}
	var out []string
	for _, w := range inv.Workloads {
		if own[w.Cluster()+"/"+w.Namespace()+"/"+w.ServiceAccount()] {
			out = append(out, w.Identity())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func statementName(st *model.Statement) string {
	if st.Sid() != "" {
		return st.Sid()
	}
	return "#" + strconv.Itoa(st.Index())
}
