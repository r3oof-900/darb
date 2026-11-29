package k8s

import (
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/r3oof-900/darb/internal/collect/k8sraw"
	"github.com/r3oof-900/darb/internal/coverage"
	"github.com/r3oof-900/darb/internal/normalize"
)

func ownerRef(kind, name, uid string, controller bool) []metav1.OwnerReference {
	return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: types.UID(uid), Controller: &controller}}
}

func meta(ns, name, uid string, owners []metav1.OwnerReference) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(uid), OwnerReferences: owners}
}

func pod(ns, name, uid string, owners []metav1.OwnerReference) *k8sraw.Object {
	return &k8sraw.Object{Kind: "Pod", Namespace: ns, Name: name, Obj: &corev1.Pod{ObjectMeta: meta(ns, name, uid, owners)}}
}

func replicaSet(ns, name, uid string, owners []metav1.OwnerReference) *k8sraw.Object {
	return &k8sraw.Object{Kind: "ReplicaSet", Namespace: ns, Name: name, Obj: &appsv1.ReplicaSet{ObjectMeta: meta(ns, name, uid, owners)}}
}

// Item 17: an object a workload controller of the input owns is attributed
// to its top owner in the input; anything else stays a workload.
func TestOwnedObjectsAreAttributedToTheirTopOwner(t *testing.T) {
	objs := &k8sraw.Objects{Cluster: "c1", Items: []*k8sraw.Object{
		{Kind: "Deployment", Namespace: "web", Name: "d", Obj: &appsv1.Deployment{ObjectMeta: meta("web", "d", "", nil)}},
		replicaSet("web", "d-1", "rs-uid", ownerRef("Deployment", "d", "d-uid", true)), // the manifest of d states no UID
		pod("web", "d-1-a", "", ownerRef("ReplicaSet", "d-1", "rs-uid", true)),
		pod("web", "lone", "", nil),
		pod("web", "orphan", "", ownerRef("ReplicaSet", "gone", "", true)),
		pod("web", "other-uid", "", ownerRef("ReplicaSet", "d-1", "another-uid", true)),
		pod("web", "gc-only", "", ownerRef("ReplicaSet", "d-1", "rs-uid", false)),
		pod("web", "custom", "", ownerRef("Rollout", "d", "", true)),
		pod("tools", "d-1-b", "", ownerRef("ReplicaSet", "d-1", "rs-uid", true)), // owners are in the object's namespace
		replicaSet("web", "e-1", "", ownerRef("Deployment", "e", "", true)),      // e is not in the input
		pod("web", "e-1-a", "", ownerRef("ReplicaSet", "e-1", "", true)),
	}}
	b := normalize.NewBuilder()
	Normalize(objs, b, &coverage.Recorder{})
	inv, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range inv.Workloads {
		got = append(got, w.Identity())
	}
	slices.Sort(got)
	want := []string{
		"k8s:c1/tools/Pod/d-1-b",
		"k8s:c1/web/Deployment/d",
		"k8s:c1/web/Pod/custom",
		"k8s:c1/web/Pod/gc-only",
		"k8s:c1/web/Pod/lone",
		"k8s:c1/web/Pod/orphan",
		"k8s:c1/web/Pod/other-uid",
		"k8s:c1/web/ReplicaSet/e-1",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("workloads\n got %v\nwant %v", got, want)
	}
}
