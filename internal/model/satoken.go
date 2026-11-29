package model

// ServiceAccountToken is a Kubernetes Secret that holds a service account's
// legacy token (item 15, DESIGN.md §5): the account it authenticates as,
// and how darb knows it is a token.
type ServiceAccountToken struct {
	// Account: the service account's name (annotation
	// kubernetes.io/service-account.name), in the Secret's namespace.
	Account string
	// ByType: the Secret's type is kubernetes.io/service-account-token
	// (stated in a manifest, or the live list filtered on it); false when
	// only the annotation says so (the type is not known): a token at the
	// worst case, with lower confidence.
	ByType bool
}

// Token returns the service account token the Secret holds; ok is false for
// any other resource.
func (r *Resource) Token() (t ServiceAccountToken, ok bool) { return r.token, r.token.Account != "" }

// Annotation and type of a service account token Secret (Kubernetes ›
// Service account token Secrets).
const (
	AnnotationServiceAccountName  = "kubernetes.io/service-account.name"
	SecretTypeServiceAccountToken = "kubernetes.io/service-account-token" //nolint:gosec // G101: a Secret type name, not a credential.
)
