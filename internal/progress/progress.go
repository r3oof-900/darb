// Package progress carries what a live collection is doing, for a caller
// that shows it as it happens (darb serve). It never changes what is
// collected: a collector reports and goes on, and a nil Func does nothing,
// so a collection with and without a Func returns the same data.
package progress

// Kind is what happened.
type Kind string

const (
	// ServiceStarted is sent when a service starts (IAM, S3, KMS in a
	// region, a cluster's API server).
	ServiceStarted Kind = "service_started"
	// Call is sent when one API call, or one page of a listing, ends; OK
	// says how.
	Call Kind = "call"
	// ServiceDone is sent when a service ends; OK is false when one of
	// its calls failed (the failure is a coverage gap of the report).
	ServiceDone Kind = "service_done"
)

// Event is one step of a collection. Detail is a failed call's outcome as
// the collector records it, not redacted here: a caller that shows it
// redacts it first.
type Event struct {
	Kind    Kind
	Source  string // the collector: "aws-live" or "k8s-live"
	Service string
	Region  string // the region, or the cluster for k8s-live; "" for a global service
	API     string
	OK      bool
	Detail  string
}

// Func receives events. Collectors call it from several goroutines at
// once: it must be safe for concurrent use and return quickly. Each call
// gets an event of its own.
type Func func(e *Event)

// Emit calls f with e, when f is set.
func (f Func) Emit(e *Event) {
	if f != nil {
		f(e)
	}
}
