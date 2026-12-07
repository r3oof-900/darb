package app

import (
	"context"

	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/pkg/schema"
)

// AttachFixes remediates every path finding of the report (scan --fixes):
// the same plans, patches and two-level verification as darb remediate
// (DESIGN.md §9), attached to the finding in output order.
func AttachFixes(ctx context.Context, in *Inputs, l *Loaded, a *Analysis, r *schema.Report) error {
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Kind != rules.KindPath {
			continue
		}
		rem, err := Remediate(ctx, in, l, a, f.Fingerprint)
		if err != nil {
			return err
		}
		f.Remediation = remediationOf(rem)
	}
	return nil
}

// FindingFix remediates one finding (darb serve, on demand) and states it
// as the report does (scan --fixes): the same plans, patches and
// verifications. On a live scan, level 2 does not run (no files): every
// fix says it is verified in darb's model only.
func FindingFix(ctx context.Context, in *Inputs, l *Loaded, a *Analysis, fp string) (*schema.Remediation, error) {
	rem, err := Remediate(ctx, in, l, a, fp)
	if err != nil {
		return nil, err
	}
	return remediationOf(rem), nil
}

// Stated is a remediation as the report states it (scan --fixes): darb
// serve remediates a finding once and both states it and exports it.
func Stated(r *Remediation) *schema.Remediation { return remediationOf(r) }

// remediationOf is a remediation as the report states it.
func remediationOf(r *Remediation) *schema.Remediation {
	out := &schema.Remediation{Fixes: []schema.Fix{}, Note: r.Note, Pending: r.Plan.Pending, Missing: r.Plan.Missing, NoFix: r.Plan.NoFix}
	for _, fix := range append([]*Remediation{r}, r.Others...) {
		if fix.Plan.Strategy == "" {
			continue // resolve steps only, an unconfirmed path, or no fix: nothing to apply
		}
		sf := schema.Fix{
			Strategy: fix.Plan.Strategy, Suggestion: fix.Plan.Suggestion, Changes: []schema.Change{},
			VerifiedInMemory: fix.Memory.OK, VerifiedOnFiles: fix.Files.OK, Pending: fix.Memory.Pending,
		}
		switch {
		case !fix.Memory.OK:
			sf.Reasons = fix.Memory.Reasons
		case !fix.Files.OK:
			sf.Reasons = fix.Files.Reasons
		}
		for i := range fix.Plan.Changes {
			c := &fix.Plan.Changes[i]
			sf.Changes = append(sf.Changes, schema.Change{Edge: c.Edge, Side: c.Side, Kind: c.Kind, Cost: c.Cost, Why: c.Why, TODO: c.TODO})
		}
		if fix.Patch != nil {
			sf.Diff, sf.TODO = fix.Patch.Diff(), fix.Patch.TODO
			for i := range fix.Patch.Policies {
				p := &fix.Patch.Policies[i]
				sf.Policies = append(sf.Policies, schema.Policy{ID: p.ID, Note: p.Note, Document: p.Document})
			}
		}
		out.Fixes = append(out.Fixes, sf)
	}
	return out
}
