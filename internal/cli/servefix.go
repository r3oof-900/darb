package cli

import (
	"context"
	"strings"
	"sync"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

// fixer remediates the path findings of one scan's report for darb serve,
// on demand, from that scan's inputs, load and analysis (scan --fixes's
// remediation of one finding). One at a time: they are shared. Each result
// is kept: a finding is remediated once.
type fixer struct {
	in *app.Inputs
	l  *app.Loaded
	a  *app.Analysis

	mu   sync.Mutex
	done map[string]*schema.Remediation
}

// Fix remediates the finding with fingerprint fp (serve.ErrNoFinding: the
// scan has none).
func (x *fixer) Fix(ctx context.Context, fp string) (*schema.Remediation, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if rem, ok := x.done[fp]; ok {
		return rem, nil
	}
	rem, err := app.FindingFix(ctx, x.in, x.l, x.a, fp)
	if err != nil {
		if strings.Contains(err.Error(), "fingerprint") {
			return nil, serve.ErrNoFinding
		}
		return nil, err
	}
	if x.done == nil {
		x.done = map[string]*schema.Remediation{}
	}
	x.done[fp] = rem
	return rem, nil
}
