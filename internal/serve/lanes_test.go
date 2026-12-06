package serve

import (
	"encoding/json"
	"testing"
)

// Each path finding's names come with their lanes, in path order: the
// entry, then each hop's target; the same lanes the map gives the path
// drawn alone (/graph?path=).
func TestFindingsGiveEachPathsLanes(t *testing.T) {
	rep := testReport()
	_, get := reportFixture(t, rep)
	_, body := get("/api/v1/findings")
	var got findingsBody
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	paths := 0
	for _, f := range rep.Findings {
		ls, ok := got.Lanes[f.Fingerprint]
		if f.Kind != "path" {
			if ok {
				t.Errorf("%s (%s) has lanes", f.Fingerprint, f.Kind)
			}
			continue
		}
		paths++
		if len(ls) != len(f.Hops)+1 || ls[0] != "entry" || ls[len(ls)-1] != "jewel" {
			t.Errorf("%s: lanes %v for %d hops", f.Fingerprint, ls, len(f.Hops))
			continue
		}
		_, gb := get("/api/v1/graph?path=" + f.Fingerprint)
		var g graphBody
		if err := json.Unmarshal(gb, &g); err != nil {
			t.Fatal(err)
		}
		drawn := map[string]string{}
		for _, n := range g.Nodes {
			drawn[n.ID] = n.Lane
		}
		ids := []string{f.Hops[0].From}
		for _, h := range f.Hops {
			ids = append(ids, h.To)
		}
		for i, id := range ids {
			if drawn[id] != ls[i] {
				t.Errorf("%s: %s is %q, the map draws it %q", f.Fingerprint, id, ls[i], drawn[id])
			}
		}
	}
	if paths == 0 || len(got.Lanes) != paths {
		t.Errorf("%d path findings, %d with lanes", paths, len(got.Lanes))
	}
}

// The lanes of the engine's own node kinds, mid-path: an identity (IAM, a
// Kubernetes service account, user or group, an RBAC subject) or the access
// it uses (a key, a secret, a bucket, a workload).
func TestLanesOfTheEnginesKinds(t *testing.T) {
	for kind, want := range map[string]string{
		"aws:iam:role": "identity", "aws:iam:user": "identity", "k8s:serviceaccount": "identity",
		"k8s:user": "identity", "k8s:group": "identity", "k8s:subject:rbac-escalated": "identity",
		"aws:kms:key": "access", "k8s:secret": "access", "aws:secretsmanager:secret": "access",
		"aws:s3:bucket": "access", "k8s:workload": "access",
	} {
		if got := lane(kind, false, false); got != want {
			t.Errorf("%s: %q, want %q", kind, got, want)
		}
	}
	if lane("k8s:serviceaccount", true, false) != "entry" || lane("k8s:serviceaccount", false, true) != "jewel" {
		t.Error("the first node is the entry and the last the jewel, whatever their kind")
	}
}
