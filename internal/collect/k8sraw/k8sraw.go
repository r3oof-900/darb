package k8sraw

import (
	"cmp"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// WorkloadControllers are the controllers whose pod template darb
// analyses. An object one of them owns (the Pods of a ReplicaSet, the
// ReplicaSets of a Deployment, the Jobs of a CronJob) is attributed to its
// owner: the live collector skips it, a manifest scan when its owner is in
// the input (DESIGN.md "Owned objects", item 17).
func WorkloadControllers() []string {
	return []string{"Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "CronJob"}
}

// ControllerOwner is obj's controller owner reference when that owner is
// a workload controller (WorkloadControllers); an owner reference that is
// not the controller only ties garbage collection, and is ignored.
func ControllerOwner(obj runtime.Object) (*metav1.OwnerReference, bool) {
	m, ok := obj.(metav1.Object)
	if !ok {
		return nil, false
	}
	owner := metav1.GetControllerOf(m)
	if owner == nil || !slices.Contains(WorkloadControllers(), owner.Kind) {
		return nil, false
	}
	return owner, true
}

// Pos is where an object starts (1-based line).
type Pos struct {
	File string
	Line int
}

// Object is one decoded Kubernetes object with its source position.
type Object struct {
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	Obj        runtime.Object // a typed k8s.io/api object
	Pos        Pos
}

// Objects is what the manifest collector returns for one cluster.
type Objects struct {
	Cluster string
	Items   []*Object
}

// Sort orders objects by kind, namespace, name, then position.
func (o *Objects) Sort() {
	slices.SortFunc(o.Items, func(a, b *Object) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Namespace, b.Namespace),
			strings.Compare(a.Name, b.Name), strings.Compare(a.Pos.File, b.Pos.File), cmp.Compare(a.Pos.Line, b.Pos.Line))
	})
}
