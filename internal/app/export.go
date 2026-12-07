package app

import (
	"errors"
	"fmt"

	"github.com/r3oof-900/darb/internal/export"
)

// ErrNoSuchFix is returned when the remediation has no fix at that index.
var ErrNoSuchFix = errors.New("no such fix")

// ExportInput is fix i of a remediation (in the order the report lists
// them, remediationOf) as export builds it: the finding, both
// verifications, the changes, and the inline policies the patch replaces
// or deletes, each with its document as darb read it. What export cannot
// script is a TODO, so the export holds plan.md only: an edit the patch
// could not place, a step left pending, a change to the input files
// (Terraform or Kubernetes: darb remediate --write applies those), or a
// policy that is not an inline policy of a role, user or group.
func ExportInput(r *Remediation, i int, src *export.Source, allowRevoke bool) (*export.Input, error) {
	var fixes []*Remediation
	for _, fix := range append([]*Remediation{r}, r.Others...) {
		if fix.Plan.Strategy != "" {
			fixes = append(fixes, fix)
		}
	}
	if i < 0 || i >= len(fixes) {
		return nil, fmt.Errorf("%w: %d of %d", ErrNoSuchFix, i, len(fixes))
	}
	fix, f := fixes[i], r.Finding
	in := &export.Input{
		Finding: export.Finding{
			Rule: f.Rule, Title: f.Title, Fingerprint: f.Fingerprint,
			Severity: f.Factors.Severity, Entry: f.Entry, Jewel: f.Jewel,
		},
		Fix: export.Fix{
			Strategy:         fix.Plan.Strategy,
			VerifiedInMemory: fix.Memory.OK, VerifiedOnFiles: fix.Files.OK,
		},
		Source: *src, AllowRevoke: allowRevoke,
	}
	x := &in.Fix
	switch {
	case !fix.Memory.OK:
		x.Reasons = fix.Memory.Reasons
	case !fix.Files.OK:
		x.Reasons = fix.Files.Reasons
	}
	if fix.Memory.Pending != "" {
		x.TODO = append(x.TODO, "only the known steps are verified: "+fix.Memory.Pending)
	}
	for j := range fix.Plan.Changes {
		c := &fix.Plan.Changes[j]
		x.Changes = append(x.Changes, export.Change{Edge: c.Edge, Side: c.Side, Kind: c.Kind, Why: c.Why})
		if c.TODO != "" {
			x.TODO = append(x.TODO, c.TODO)
		}
	}
	if fix.Patch == nil {
		return in, nil
	}
	x.TODO = append(x.TODO, fix.Patch.TODO...)
	for _, fc := range fix.Patch.Files {
		x.TODO = append(x.TODO, fc.Path+": a change to an input file; darb remediate --write applies it")
	}
	for j := range fix.Patch.Policies {
		p := &fix.Patch.Policies[j]
		if p.OwnerKind == "" {
			x.TODO = append(x.TODO, p.Note)
			continue
		}
		x.Policies = append(x.Policies, export.Policy{
			OwnerKind: p.OwnerKind, OwnerName: p.OwnerName, Account: p.Account, Name: p.Name,
			Before: p.Before, After: p.Document,
		})
	}
	return in, nil
}
