package access

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// Destruction (catalog 2.4.0, DESIGN.md 7.3): a principal that can delete a
// crown jewel's data destroys it for its owner (the ransomware case) whether
// or not it can read it. Writes are not counted: a writer (an exporter, a
// rotation function) is ordinary, and versioning keeps what it overwrites. CAN_DESTROY is evaluated
// like a read, three-valued, with the principal's identity policies, its
// boundary and the resource's policy; it is never a hop of a path (paths end
// at reads) and has no cut: DARB-POST-014 reports the destroyers an entry
// point reaches. A KMS key is a means to data, not a target, as for reads.

// destroyer: the actions that destroy one data kind and the resource each
// is authorized on.
type destroyer struct {
	actions []string
	target  func(j *model.Resource) string
}

func destroyers() map[model.NodeKind]destroyer {
	self := func(j *model.Resource) string { return j.ARN() }
	return map[model.NodeKind]destroyer{
		// Object actions are authorized on the object ARN (S3 User Guide ›
		// Policy resources): every object of the bucket is named "bucket/*";
		// a grant on a narrower prefix is not counted.
		model.KindS3Bucket: {actions: []string{"s3:DeleteObject"}, target: func(j *model.Resource) string { return j.ARN() + "/*" }},
		// Secrets Manager › DeleteSecret; Systems Manager › DeleteParameter,
		// DeleteParameters (both authorized on the parameter).
		model.KindSecret:       {actions: []string{"secretsmanager:DeleteSecret"}, target: self},
		model.KindSSMParameter: {actions: []string{"ssm:DeleteParameter", "ssm:DeleteParameters"}, target: self},
	}
}

// destroys adds CAN_DESTROY from every role and user to every crown jewel
// whose data it can delete.
func (b *builder) destroys() {
	how := destroyers()
	for _, j := range b.opts.Jewels {
		d, ok := how[j.Kind()]
		if !ok {
			continue
		}
		target := d.target(j)
		for _, role := range slices.Concat(b.roles, b.users, b.order) {
			b.destroy(role, j, d.actions, target)
		}
	}
}

// destroy evaluates each action and adds one edge with the strongest
// verdict; its evidence names every action granted.
func (b *builder) destroy(role *model.Principal, j *model.Resource, actions []string, target string) {
	principal := b.session(role)
	set := b.identitySet(role, b.resourceDocs(role, j.ID(), j.ARN()), false)
	best := eval.Decision{Verdict: eval.ImplicitDeny}
	var granted []string
	for _, action := range actions {
		req := &eval.Request{Principal: principal, Action: action, Resource: target, ResourceAccount: j.Account(), Context: b.context(role, action, target, nil)}
		d := eval.Evaluate(req, set)
		if !grants(d.Verdict) {
			continue
		}
		granted = append(granted, action)
		if d.Verdict.Grants() > best.Verdict.Grants() {
			best = d
		}
	}
	if len(granted) == 0 {
		return
	}
	b.g.Node(j.ID(), j.Kind(), j.ARN())
	b.edge(role.ID(), j.ID(), graph.CanDestroy, "", &best, func(e *graph.Edge) {
		e.Evidence = append([]string{"may " + strings.Join(granted, ", ") + " on " + target}, e.Evidence...)
		e.Fixes = []graph.Fix{} // never cut: no path goes through it
	})
}
