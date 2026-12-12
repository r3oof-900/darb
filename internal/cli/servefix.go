package cli

import (
	"context"
	"strings"
	"sync"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/export"
	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

// fixer remediates the path findings of one scan's report for darb serve,
// on demand, from that scan's inputs, load and analysis (scan --fixes's
// remediation of one finding), and gives a fix to export. One at a time:
// they are shared. Each remediation is kept: a finding is remediated once.
// src is the data the scan read (export.Source): what an export's files
// say it is built on; origin is the same for the page, which words it.
type fixer struct {
	in     *app.Inputs
	l      *app.Loaded
	a      *app.Analysis
	src    export.Source
	origin serve.ExportOrigin
	// local: the scan read local files only (darb serve's page, below an
	// --allow-dir root): its patches may be written to them.
	local bool

	mu     sync.Mutex
	done   map[string]*app.Remediation
	stated map[string]*schema.Remediation
}

// remediate: the finding's remediation, computed once (serve.ErrNoFinding:
// the scan has none).
func (x *fixer) remediate(ctx context.Context, fp string) (*app.Remediation, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if r, ok := x.done[fp]; ok {
		return r, nil
	}
	r, err := app.Remediate(ctx, x.in, x.l, x.a, fp)
	if err != nil {
		if strings.Contains(err.Error(), "fingerprint") {
			return nil, serve.ErrNoFinding
		}
		return nil, err
	}
	if x.done == nil {
		x.done = map[string]*app.Remediation{}
	}
	x.done[fp] = r
	return r, nil
}

// Fix states the finding's remediation as the report does (once).
func (x *fixer) Fix(ctx context.Context, fp string) (*schema.Remediation, error) {
	r, err := x.remediate(ctx, fp)
	if err != nil {
		return nil, err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if rem, ok := x.stated[fp]; ok {
		return rem, nil
	}
	if x.stated == nil {
		x.stated = map[string]*schema.Remediation{}
	}
	x.stated[fp] = app.Stated(r)
	return x.stated[fp], nil
}

// ExportInput is fix i of the finding's remediation, to export
// (serve.ErrNoFix: no such fix). The revoke confirmation is the server's
// to set.
func (x *fixer) ExportInput(ctx context.Context, fp string, i int) (*export.Input, error) {
	r, err := x.remediate(ctx, fp)
	if err != nil {
		return nil, err
	}
	in, err := app.ExportInput(r, i, &x.src, false)
	if err != nil {
		return nil, serve.ErrNoFix
	}
	return in, nil
}

// ExportOrigin: what the scan's data is, for the page.
func (x *fixer) ExportOrigin() serve.ExportOrigin { return x.origin }
