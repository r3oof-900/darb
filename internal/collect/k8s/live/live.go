package live

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"

	"github.com/r3oof-900/darb/internal/collect/k8sraw"
	"github.com/r3oof-900/darb/internal/coverage"
	"github.com/r3oof-900/darb/internal/progress"
)

// Name identifies this collector in coverage gaps.
const Name = "k8s-live"

// Clients reads one cluster: typed lists, and metadata-only lists for
// Secrets (the API server never sends their data).
type Clients struct {
	Typed    kubernetes.Interface
	Metadata metadata.Interface
	// Insecure: TLS verification is off for this cluster (reported).
	Insecure bool
}

// NewClients makes the clients of cfg.
func NewClients(cfg *rest.Config) (*Clients, error) {
	typed, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Name, err)
	}
	meta, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Name, err)
	}
	return &Clients{Typed: typed, Metadata: meta, Insecure: cfg.Insecure}, nil
}

// Options configure the collection of one cluster.
type Options struct {
	Cluster string
	Clients *Clients
	// PageSize is each list call's Limit; default 500.
	PageSize int64
	// CallTimeout bounds each page; default 30s.
	CallTimeout time.Duration
	// Progress, when set, is told when the cluster's collection starts and
	// ends and when each page ends (darb serve shows it). It only reports:
	// the objects are the same with and without it.
	Progress progress.Func
}

// ErrNothingCollected is returned when not one list succeeded (the cluster is unreachable
// or nothing is allowed); exit code 3, never a clean result.
var ErrNothingCollected = errors.New(Name + ": nothing could be listed")

// Collect lists the cluster's objects, page by page (Limit/Continue). A
// list that fails is a coverage gap and that kind is unknown; only the
// caller cancelling ctx stops the collection. Objects a controller owns
// (the Pods of a ReplicaSet, the ReplicaSets of a Deployment, the Jobs of
// a CronJob) are skipped: their owner's template is analysed, as in a
// manifest scan.
func Collect(ctx context.Context, o *Options, rec *coverage.Recorder) (*k8sraw.Objects, error) {
	c := &collector{o: o, rec: rec, out: &k8sraw.Objects{Cluster: o.Cluster}}
	c.pageSize = cmp.Or(o.PageSize, 500)
	c.timeout = cmp.Or(o.CallTimeout, 30*time.Second)
	o.Progress.Emit(&progress.Event{Kind: progress.ServiceStarted, Source: Name, Service: service, Region: o.Cluster})
	objs, err := c.collect(ctx)
	o.Progress.Emit(&progress.Event{Kind: progress.ServiceDone, Source: Name, Service: service, Region: o.Cluster, OK: err == nil && !c.failed})
	return objs, err
}

type collector struct {
	o        *Options
	rec      *coverage.Recorder
	out      *k8sraw.Objects
	pageSize int64
	timeout  time.Duration
	listed   int  // successful list operations
	failed   bool // a call failed (a gap)
}

// service names the Kubernetes API in progress events.
const service = "kubernetes"

func (c *collector) collect(ctx context.Context) (*k8sraw.Objects, error) {
	for _, k := range kinds() {
		if err := c.listKind(ctx, &k); err != nil {
			return nil, err
		}
	}
	if err := c.secrets(ctx); err != nil {
		return nil, err
	}
	if err := c.awsAuth(ctx); err != nil {
		return nil, err
	}
	if c.listed == 0 {
		return nil, ErrNothingCollected
	}
	c.out.Sort()
	return c.out, nil
}

// page runs one call with the timeout; it returns an error only when the
// caller's ctx is done, and records any other failure as a gap.
func (c *collector) page(ctx context.Context, api string, fn func(context.Context) error) (ok bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, c.timeout)
	err = fn(cctx)
	cancel()
	if ctx.Err() != nil {
		return false, fmt.Errorf("%s: %w", Name, ctx.Err())
	}
	ev := &progress.Event{Kind: progress.Call, Source: Name, Service: service, Region: c.o.Cluster, API: api, OK: err == nil}
	if err != nil {
		g := &coverage.Gap{Kind: kindOf(err), Source: Name, Service: service, Address: c.o.Cluster, API: api, Detail: err.Error()}
		c.rec.Add(g)
		c.failed = true
		ev.Detail = string(g.Kind) + ": " + g.Detail
	}
	c.o.Progress.Emit(ev)
	return err == nil, nil
}

func kindOf(err error) coverage.Kind {
	switch {
	case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err):
		return coverage.KindAccessDenied
	case apierrors.IsTooManyRequests(err):
		return coverage.KindThrottled
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err), errors.Is(err, context.DeadlineExceeded):
		return coverage.KindTimeout
	}
	return coverage.KindAPIError
}

// listKind lists every page of one kind. A failure part-way keeps nothing
// of that kind: a partial list would read as "these are all".
func (c *collector) listKind(ctx context.Context, k *kind) error {
	var objs []runtime.Object
	opts := metav1.ListOptions{Limit: c.pageSize}
	for {
		var cont string
		ok, err := c.page(ctx, "list "+k.resource, func(ctx context.Context) error {
			items, next, lerr := k.list(ctx, c.o.Clients, opts)
			objs, cont = append(objs, items...), next
			return lerr
		})
		if err != nil || !ok {
			return err
		}
		if cont == "" {
			break
		}
		opts.Continue = cont
	}
	c.listed++
	for _, obj := range objs {
		c.add(k.gvk, obj)
	}
	return nil
}

func (c *collector) add(gvk schema.GroupVersionKind, obj runtime.Object) {
	m, ok := obj.(metav1.Object)
	if !ok {
		return
	}
	if _, owned := k8sraw.ControllerOwner(obj); owned {
		return
	}
	m.SetManagedFields(nil)
	obj.GetObjectKind().SetGroupVersionKind(gvk)
	c.out.Items = append(c.out.Items, &k8sraw.Object{
		APIVersion: gvk.GroupVersion().String(), Kind: gvk.Kind, Namespace: m.GetNamespace(), Name: m.GetName(), Obj: obj,
	})
}

// secrets lists Secrets as metadata only (PartialObjectMetadataList): the
// API server returns names, namespaces, labels and annotations, never data.
func (c *collector) secrets(ctx context.Context) error {
	var items []metav1.PartialObjectMetadata
	opts := metav1.ListOptions{Limit: c.pageSize}
	res := c.o.Clients.Metadata.Resource(schema.GroupVersionResource{Version: "v1", Resource: "secrets"})
	for {
		var cont string
		ok, err := c.page(ctx, "list secrets (metadata)", func(ctx context.Context) error {
			l, lerr := res.List(ctx, opts)
			if lerr == nil {
				items, cont = append(items, l.Items...), l.Continue
			}
			return lerr
		})
		if err != nil || !ok {
			return err
		}
		if cont == "" {
			break
		}
		opts.Continue = cont
	}
	c.listed++
	tokens, typed := c.tokenSecrets(ctx, res)
	for i := range items {
		meta := items[i].ObjectMeta
		meta.ManagedFields = nil
		s := &corev1.Secret{ObjectMeta: meta}
		if typed { // the type is known for every Secret: a token or not
			s.Type = corev1.SecretTypeOpaque
			if tokens[meta.Namespace+"/"+meta.Name] {
				s.Type = corev1.SecretTypeServiceAccountToken
			}
		}
		c.add(gvk("", "v1", "Secret"), s)
	}
	return nil
}

// tokenSecrets lists, metadata only, the Secrets of type
// kubernetes.io/service-account-token (a field selector the API server
// supports for Secrets; it never returns data): every one is a token.
// typed is false when the list failed: the type of every Secret is then
// unknown and the service-account annotation alone decides, at the worst
// case (the normalizer's note names those Secrets). The failure is not a
// gap: no decision is lost, only certainty.
func (c *collector) tokenSecrets(ctx context.Context, res metadata.ResourceInterface) (tokens map[string]bool, typed bool) {
	tokens = map[string]bool{}
	opts := metav1.ListOptions{Limit: c.pageSize, FieldSelector: "type=" + string(corev1.SecretTypeServiceAccountToken)}
	for {
		cctx, cancel := context.WithTimeout(ctx, c.timeout)
		l, err := res.List(cctx, opts)
		cancel()
		if err != nil {
			return nil, false
		}
		for i := range l.Items {
			tokens[l.Items[i].Namespace+"/"+l.Items[i].Name] = true
		}
		if l.Continue == "" {
			return tokens, true
		}
		opts.Continue = l.Continue
	}
}

// awsAuth reads the kube-system/aws-auth ConfigMap (EKS IAM mappings), the
// one ConfigMap darb analyses; a cluster without it is not an error.
func (c *collector) awsAuth(ctx context.Context) error {
	var cm *corev1.ConfigMap
	notFound := false
	ok, err := c.page(ctx, "get configmaps kube-system/aws-auth", func(ctx context.Context) error {
		got, gerr := c.o.Clients.Typed.CoreV1().ConfigMaps("kube-system").Get(ctx, "aws-auth", metav1.GetOptions{})
		if apierrors.IsNotFound(gerr) {
			notFound = true
			return nil
		}
		cm = got
		return gerr
	})
	if err != nil || !ok || notFound {
		return err
	}
	c.listed++
	c.add(gvk("", "v1", "ConfigMap"), cm)
	return nil
}
