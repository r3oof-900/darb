package live

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/r3oof-900/darb/internal/coverage"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/normalize"
	normk8s "github.com/r3oof-900/darb/internal/normalize/k8s"
)

// A live scan reads Secrets as metadata, without their type. The list
// filtered on type=kubernetes.io/service-account-token says which hold a
// token (item 15); when the API server rejects that filter, the
// service-account annotation alone decides, at the worst case (not a gap).
func TestLiveTokenSecrets(t *testing.T) {
	annotated := func(name string) metav1.PartialObjectMetadata {
		return metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: name, Annotations: map[string]string{model.AnnotationServiceAccountName: "scanner"},
		}}
	}
	token, opaque := annotated("scanner-token"), annotated("copied-annotation")
	for _, c := range []struct {
		name   string
		reject bool
		want   map[string]model.ServiceAccountToken
	}{
		{"filter supported", false, map[string]model.ServiceAccountToken{
			"scanner-token": {Account: "scanner", ByType: true}, "copied-annotation": {},
		}},
		{"filter rejected", true, map[string]model.ServiceAccountToken{
			"scanner-token": {Account: "scanner"}, "copied-annotation": {Account: "scanner"},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			md := newMetadata(&token, &opaque)
			md.PrependReactor("list", "secrets", typeFilter(c.reject, token))
			rec := &coverage.Recorder{}
			objs, err := Collect(context.Background(), &Options{Cluster: "prod", Clients: &Clients{Typed: fake.NewClientset(), Metadata: md}}, rec)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Len() != 0 {
				t.Errorf("a rejected filter loses no decision: no gap (%v)", rec.Gaps())
			}
			b := normalize.NewBuilder()
			normk8s.Normalize(objs, b, &coverage.Recorder{})
			inv, err := b.Build()
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range inv.Resources {
				got, _ := r.Token()
				name := r.ARN()[len(r.ARN())-len("scanner-token"):]
				if r.ARN()[len(r.ARN())-len("copied-annotation"):] == "copied-annotation" {
					name = "copied-annotation"
				}
				if got != c.want[name] {
					t.Errorf("%s: %+v, want %+v", r.ARN(), got, c.want[name])
				}
			}
		})
	}
}

// typeFilter answers the list filtered on the Secret type with the token
// Secrets only, or rejects it as an API server without that field does.
func typeFilter(reject bool, tokens ...metav1.PartialObjectMetadata) k8stesting.ReactionFunc {
	return func(action k8stesting.Action) (bool, runtime.Object, error) {
		l, ok := action.(k8stesting.ListAction)
		if !ok {
			return false, nil, nil
		}
		if want, found := l.GetListRestrictions().Fields.RequiresExactMatch("type"); !found || want != string(corev1.SecretTypeServiceAccountToken) {
			return false, nil, nil
		}
		if reject {
			return true, nil, apierrors.NewBadRequest("field label not supported: type")
		}
		return true, metaList(tokens), nil
	}
}

// metaList: the fake metadata client's list form (a metav1.List of
// PartialObjectMetadata).
func metaList(items []metav1.PartialObjectMetadata) *metav1.List {
	l := &metav1.List{}
	for i := range items {
		l.Items = append(l.Items, runtime.RawExtension{Object: &items[i]})
	}
	return l
}
