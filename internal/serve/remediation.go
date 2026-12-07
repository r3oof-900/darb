package serve

import (
	"context"
	"errors"
	"net/http"

	"github.com/r3oof-900/darb/pkg/schema"
)

// Fixer remediates a path finding of the report it came with, on demand:
// darb remediate's plans, patch and verifications, stated as the report's
// remediation (scan --fixes). Nothing is written and nothing is run. On a
// live scan, level 2 does not run (there are no files): each fix says it
// is verified in darb's model only. A call may take seconds.
type Fixer interface {
	Fix(ctx context.Context, fingerprint string) (*schema.Remediation, error)
}

// ErrNoFinding is a Fixer's error for a fingerprint the report does not
// have.
var ErrNoFinding = errors.New("no such finding")

// remediationBody is GET /api/v1/fixes/{fingerprint}/remediation.
type remediationBody struct {
	Fingerprint string              `json:"fingerprint"`
	Remediation *schema.Remediation `json:"remediation"`
}

// remediation remediates one path finding of the report served, with the
// fixer that came with it (404: no report, no such path finding, or no
// fixer for this report).
func (s *Server) remediation(w http.ResponseWriter, r *http.Request) {
	l := s.cur.Load()
	fp := r.PathValue("fingerprint")
	if l == nil || l.fix == nil || !isPath(l.rep, fp) {
		fail(w, http.StatusNotFound, "no path finding with this fingerprint has a remediation")
		return
	}
	rem, err := l.fix.Fix(r.Context(), fp)
	switch {
	case errors.Is(err, ErrNoFinding):
		fail(w, http.StatusNotFound, "no path finding with this fingerprint has a remediation")
		return
	case err != nil:
		s.log.Warn("remediation failed", "fingerprint", fp, "error", err)
		fail(w, http.StatusInternalServerError, "the remediation could not be computed")
		return
	}
	writeJSON(w, http.StatusOK, remediationBody{Fingerprint: fp, Remediation: rem})
}

// isPath reports whether rep has a path finding with fingerprint fp
// (exactly: no prefix).
func isPath(rep *schema.Report, fp string) bool {
	for i := range rep.Findings {
		if f := &rep.Findings[i]; f.Fingerprint == fp {
			return f.Kind == "path"
		}
	}
	return false
}
