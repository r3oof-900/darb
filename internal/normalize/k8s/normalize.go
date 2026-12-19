package k8s

import (
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/r3oof-900/darb/internal/collect/k8sraw"
	"github.com/r3oof-900/darb/internal/coverage"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/normalize"
)

// Name identifies this normalizer in coverage gaps.
const Name = "normalize-k8s"

// IRSA annotations (EKS User Guide › "Configure Kubernetes service accounts
// to assume an IAM role").
const (
	annotationRoleARN  = "eks.amazonaws.com/role-arn"
	annotationAudience = "eks.amazonaws.com/audience"
	defaultAudience    = "sts.amazonaws.com"
)

// workload is a pod template with its owner, used for selector matching.
type workload struct {
	node   *model.Workload
	labels map[string]string
	spec   *corev1.PodSpec
}

type norm struct {
	cluster   string
	b         *normalize.Builder
	rec       *coverage.Recorder
	workloads []*workload
	accounts  map[string]*corev1.ServiceAccount // "ns/name"
	saSource  map[string]model.SourceLocation
}

// Normalize converts decoded manifests of one cluster into canonical nodes.
func Normalize(objs *k8sraw.Objects, b *normalize.Builder, rec *coverage.Recorder) {
	n := &norm{cluster: objs.Cluster, b: b, rec: rec, accounts: map[string]*corev1.ServiceAccount{}, saSource: map[string]model.SourceLocation{}}
	for _, o := range objs.Items {
		if sa, ok := o.Obj.(*corev1.ServiceAccount); ok {
			n.accounts[o.Namespace+"/"+o.Name] = sa
			n.saSource[o.Namespace+"/"+o.Name] = loc(o)
		}
	}
	owners := controllers(objs.Items)
	for _, o := range objs.Items {
		if spec, labels, ok := podTemplate(o); ok && !owners.owns(o) {
			n.addWorkload(o, spec, labels)
		}
	}
	n.addServiceAccounts()
	n.exposures(objs.Items)
	n.rbac(objs.Items)
	n.awsAuth(objs.Items)
	n.secrets(objs.Items)
	n.networkPolicies(objs.Items)
}

// networkPolicies: an unspecified policyTypes affects ingress (documented
// default, model.DefaultNetPolTypes).
func (n *norm) networkPolicies(items []*k8sraw.Object) {
	for _, o := range items {
		np, ok := o.Obj.(*networkingv1.NetworkPolicy)
		if !ok {
			continue
		}
		p := &model.NetworkPolicy{
			Cluster: n.cluster, Namespace: o.Namespace, Name: o.Name, IngressRules: len(np.Spec.Ingress),
			SelectsAll: len(np.Spec.PodSelector.MatchLabels) == 0 && len(np.Spec.PodSelector.MatchExpressions) == 0,
			Source:     loc(o),
		}
		if len(np.Spec.PolicyTypes) == 0 {
			p.Ingress, p.Defaulted = true, []string{model.DefaultNetPolTypes}
		}
		for _, t := range np.Spec.PolicyTypes {
			p.Ingress = p.Ingress || t == networkingv1.PolicyTypeIngress
		}
		n.b.AddNetworkPolicy(p)
	}
}

func loc(o *k8sraw.Object) model.SourceLocation {
	return model.FileLocation(o.Pos.File, o.Pos.Line, o.Pos.Line, o.Kind+"/"+o.Namespace+"/"+o.Name)
}

func (n *norm) gap(kind coverage.Kind, o *k8sraw.Object, detail string) {
	n.rec.Add(&coverage.Gap{Kind: kind, Source: Name, File: o.Pos.File, Line: o.Pos.Line, Address: o.Kind + "/" + o.Namespace + "/" + o.Name, Detail: detail})
}

// workloadControllers are the workloads of the input, by kind, namespace
// and name, with their UID ("" when the manifest states none).
type workloadControllers map[string]string

func controllers(items []*k8sraw.Object) workloadControllers {
	c := workloadControllers{}
	for _, o := range items {
		if _, _, ok := podTemplate(o); ok {
			uid := ""
			if m, ok := o.Obj.(metav1.Object); ok {
				uid = string(m.GetUID())
			}
			c[o.Kind+"/"+o.Namespace+"/"+o.Name] = uid
		}
	}
	return c
}

// owns: o's controller owner is a workload controller in the input (item
// 17). o is then attributed to it: its owner's template is analysed, and
// transitively its owner's owner (a Pod of a ReplicaSet of a Deployment
// is the Deployment), as a live scan skips owned objects. When both sides
// carry a UID they must match. A Pod with no owner, or whose owner is not
// in the input, or is not a workload controller, stays a workload of its
// own.
func (c workloadControllers) owns(o *k8sraw.Object) bool {
	owner, ok := k8sraw.ControllerOwner(o.Obj)
	if !ok {
		return false
	}
	uid, present := c[owner.Kind+"/"+o.Namespace+"/"+owner.Name]
	return present && (uid == "" || owner.UID == "" || uid == string(owner.UID))
}

// podTemplate extracts the pod spec of every workload kind.
func podTemplate(o *k8sraw.Object) (*corev1.PodSpec, map[string]string, bool) {
	switch w := o.Obj.(type) {
	case *appsv1.Deployment:
		return &w.Spec.Template.Spec, w.Spec.Template.Labels, true
	case *appsv1.StatefulSet:
		return &w.Spec.Template.Spec, w.Spec.Template.Labels, true
	case *appsv1.DaemonSet:
		return &w.Spec.Template.Spec, w.Spec.Template.Labels, true
	case *appsv1.ReplicaSet:
		return &w.Spec.Template.Spec, w.Spec.Template.Labels, true
	case *batchv1.Job:
		return &w.Spec.Template.Spec, w.Spec.Template.Labels, true
	case *batchv1.CronJob:
		return &w.Spec.JobTemplate.Spec.Template.Spec, w.Spec.JobTemplate.Spec.Template.Labels, true
	case *corev1.Pod:
		return &w.Spec, w.Labels, true
	}
	return nil, nil, false
}

// addWorkload: pods without serviceAccountName run as "default"; the token
// is mounted unless the pod or its service account says otherwise
// (Kubernetes › "Configure Service Accounts for Pods").
func (n *norm) addWorkload(o *k8sraw.Object, spec *corev1.PodSpec, labels map[string]string) {
	sa := spec.ServiceAccountName
	if sa == "" {
		sa = "default"
	}
	acct, declared := n.accounts[o.Namespace+"/"+sa]
	if !declared && sa != "default" {
		n.gap(coverage.KindUnresolved, o, "service account "+o.Namespace+"/"+sa+" is not in the input")
	}
	automount, defaulted := automountOf(spec, acct, declared || sa == "default")
	from := ""
	switch {
	case spec.AutomountServiceAccountToken != nil:
		from = model.AutomountFromPod
	case acct != nil && acct.AutomountServiceAccountToken != nil:
		from = model.AutomountFromServiceAccount
	}
	w := model.NewWorkload(&model.WorkloadInput{
		Cluster: n.cluster, Namespace: o.Namespace, Kind: o.Kind, Name: o.Name, ServiceAccount: sa,
		HostNetwork: spec.HostNetwork, PrivilegedContainers: privileged(spec), AutomountToken: automount, AutomountFrom: from, Defaulted: defaulted,
		ProjectedAudiences: projectedAudiences(spec), SecretRefs: secretRefs(spec), Security: podSecurity(spec), Source: loc(o),
	})
	n.b.AddWorkload(w)
	n.workloads = append(n.workloads, &workload{node: w, labels: labels, spec: spec})
}

// automountOf: the Pod's automountServiceAccountToken wins over its service
// account's; when neither states it the token is mounted (documented
// default). A service account that is not in the input (other than the
// namespace's "default", which Kubernetes creates without the field) may
// set it, so the value is then unknown.
func automountOf(spec *corev1.PodSpec, acct *corev1.ServiceAccount, accountKnown bool) (mount model.Tri, defaulted []string) {
	switch {
	case spec.AutomountServiceAccountToken != nil:
		return model.TriOf(*spec.AutomountServiceAccountToken), nil
	case acct != nil && acct.AutomountServiceAccountToken != nil:
		return model.TriOf(*acct.AutomountServiceAccountToken), nil
	case accountKnown:
		return model.True, []string{model.DefaultAutomountToken}
	}
	return model.Unknown, nil
}

// projectedAudiences: serviceAccountToken projections with an explicit
// audience (an empty audience is the API server's own, not usable with STS).
func projectedAudiences(spec *corev1.PodSpec) []string {
	var out []string
	for i := range spec.Volumes {
		p := spec.Volumes[i].Projected
		if p == nil {
			continue
		}
		for _, src := range p.Sources {
			if t := src.ServiceAccountToken; t != nil && t.Audience != "" {
				out = append(out, t.Audience)
			}
		}
	}
	return out
}

// secretRefs: the Secrets a pod spec names: secret volumes, secret sources
// of projected volumes, and env valueFrom.secretKeyRef and envFrom
// secretRef of every container, init and ephemeral container (Kubernetes
// docs, Secrets: "Using Secrets as files from a Pod", "Using Secrets as
// environment variables"). imagePullSecrets go to the kubelet, not to the
// containers, and are not counted.
func secretRefs(spec *corev1.PodSpec) []string {
	out := volumeSecrets(spec.Volumes)
	for i := range spec.InitContainers {
		out = append(out, envSecrets(spec.InitContainers[i].Env, spec.InitContainers[i].EnvFrom)...)
	}
	for i := range spec.Containers {
		out = append(out, envSecrets(spec.Containers[i].Env, spec.Containers[i].EnvFrom)...)
	}
	for i := range spec.EphemeralContainers {
		out = append(out, envSecrets(spec.EphemeralContainers[i].Env, spec.EphemeralContainers[i].EnvFrom)...)
	}
	return out
}

func volumeSecrets(vs []corev1.Volume) []string {
	var out []string
	for i := range vs {
		v := &vs[i]
		if v.Secret != nil && v.Secret.SecretName != "" {
			out = append(out, v.Secret.SecretName)
		}
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if src.Secret != nil && src.Secret.Name != "" {
				out = append(out, src.Secret.Name)
			}
		}
	}
	return out
}

func envSecrets(env []corev1.EnvVar, from []corev1.EnvFromSource) []string {
	var out []string
	for i := range env {
		if r := env[i].ValueFrom; r != nil && r.SecretKeyRef != nil && r.SecretKeyRef.Name != "" {
			out = append(out, r.SecretKeyRef.Name)
		}
	}
	for i := range from {
		if r := from[i].SecretRef; r != nil && r.Name != "" {
			out = append(out, r.Name)
		}
	}
	return out
}

// privileged: the containers and init containers (init first) whose
// securityContext.privileged is true (unset is false, the documented
// default), by name.
func privileged(spec *corev1.PodSpec) []string {
	var out []string
	for _, cs := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
		for i := range cs {
			if sc := cs[i].SecurityContext; sc != nil && sc.Privileged != nil && *sc.Privileged {
				out = append(out, cs[i].Name)
			}
		}
	}
	return out
}

// addServiceAccounts adds every declared service account, plus the
// "default" account of each namespace a workload uses implicitly (it is
// created by Kubernetes, so it exists without a manifest).
func (n *norm) addServiceAccounts() {
	for key, sa := range n.accounts {
		s := n.saSource[key]
		n.addSA(sa.Namespace, sa.Name, sa.Annotations, sa.AutomountServiceAccountToken, &s)
	}
	for _, w := range n.workloads {
		key := w.node.Namespace() + "/default"
		if _, declared := n.accounts[key]; w.node.ServiceAccount() == "default" && !declared {
			id := model.NewID(model.KindK8sServiceAcct, model.K8sIdentity(n.cluster, w.node.Namespace(), "ServiceAccount", "default"))
			if !n.b.Has(id) {
				n.addSA(w.node.Namespace(), "default", nil, nil, w.node.Source())
			}
		}
	}
}

func (n *norm) addSA(ns, name string, ann map[string]string, automount *bool, s *model.SourceLocation) {
	var defaulted []string
	audience := ann[annotationAudience]
	if audience == "" {
		audience, defaulted = defaultAudience, append(defaulted, model.DefaultIRSAAudience)
	}
	mount := model.True
	if automount != nil {
		mount = model.TriOf(*automount)
	} else {
		defaulted = append(defaulted, model.DefaultAutomountToken)
	}
	n.b.AddServiceAccount(&model.ServiceAccount{
		ID:      model.NewID(model.KindK8sServiceAcct, model.K8sIdentity(n.cluster, ns, "ServiceAccount", name)),
		Cluster: n.cluster, Namespace: ns, Name: name, RoleARN: ann[annotationRoleARN], Audience: audience,
		AutomountToken: mount, Defaulted: defaulted, Source: *s,
	})
}

func (n *norm) secrets(items []*k8sraw.Object) {
	for _, o := range items {
		if s, ok := o.Obj.(*corev1.Secret); ok {
			n.b.AddResource(model.NewResource(&model.ResourceInput{
				Kind: model.KindK8sSecret, ARN: model.K8sIdentity(n.cluster, o.Namespace, "Secret", o.Name),
				Tags: s.Labels, Token: tokenOf(s), Source: loc(o),
			}))
		}
	}
}

// tokenOf: a Secret of type kubernetes.io/service-account-token names its
// account in the annotation kubernetes.io/service-account.name. With the
// annotation and no type (a live list could not filter on it), it is a
// token at the worst case, by the annotation alone; with another type it
// is not one.
func tokenOf(s *corev1.Secret) model.ServiceAccountToken {
	account := s.Annotations[model.AnnotationServiceAccountName]
	switch {
	case account == "":
		return model.ServiceAccountToken{}
	case string(s.Type) == model.SecretTypeServiceAccountToken:
		return model.ServiceAccountToken{Account: account, ByType: true}
	case s.Type == "":
		return model.ServiceAccountToken{Account: account}
	}
	return model.ServiceAccountToken{}
}
