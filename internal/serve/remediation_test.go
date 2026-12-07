package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

// fakeFixer remediates every fingerprint the same way, counting its calls;
// err, when set, is returned instead.
type fakeFixer struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (x *fakeFixer) Fix(_ context.Context, fp string) (*schema.Remediation, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.calls = append(x.calls, fp)
	if x.err != nil {
		return nil, x.err
	}
	return &schema.Remediation{Fixes: []schema.Fix{{
		Strategy: "root-cause", Changes: []schema.Change{}, VerifiedInMemory: true,
		Reasons:  []string{"not run: a live scan has no files to patch and rescan; verified in darb's model only"},
		Policies: []schema.Policy{{ID: tRole + "#inline/app", Note: "apply with aws iam put-role-policy", Document: `{"Version":"2012-10-17","Statement":[]}`}},
	}}}, nil
}

func TestRemediationOfAPathOnDemand(t *testing.T) {
	f, get := reportFixture(t, testReport())
	fix := &fakeFixer{}
	f.s.load(testReport(), fix)
	code, body := get("/api/v1/fixes/fp-medium/remediation")
	var got remediationBody
	if code != http.StatusOK || json.Unmarshal(body, &got) != nil {
		t.Fatalf("%d %s", code, body)
	}
	if got.Fingerprint != "fp-medium" || got.Remediation == nil || len(got.Remediation.Fixes) != 1 ||
		got.Remediation.Fixes[0].VerifiedOnFiles || len(got.Remediation.Fixes[0].Policies) != 1 {
		t.Errorf("the fixer's remediation, as it is: %s", body)
	}
	if len(fix.calls) != 1 || fix.calls[0] != "fp-medium" {
		t.Errorf("one call for the fingerprint asked: %v", fix.calls)
	}
}

// Only a path finding of the report served is remediated: a posture
// finding, a fingerprint the report does not have, or a prefix of one is
// 404, and the fixer is not called.
func TestRemediationOnlyOfAPathOfTheReport(t *testing.T) {
	f, get := reportFixture(t, testReport())
	fix := &fakeFixer{}
	f.s.load(testReport(), fix)
	for _, fp := range []string{"fp-posture", "fp-none", "fp-med"} {
		if code, _ := get("/api/v1/fixes/" + fp + "/remediation"); code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", fp, code)
		}
	}
	if len(fix.calls) != 0 {
		t.Errorf("the fixer must not be called: %v", fix.calls)
	}
}

func TestRemediationWithoutAFixer(t *testing.T) {
	_, get := reportFixture(t, testReport()) // a report, no fixer
	if code, _ := get("/api/v1/fixes/fp-medium/remediation"); code != http.StatusNotFound {
		t.Errorf("no fixer: %d, want 404", code)
	}
	_, get = reportFixture(t, nil)
	if code, _ := get("/api/v1/fixes/fp-medium/remediation"); code != http.StatusNotFound {
		t.Errorf("no report: %d, want 404", code)
	}
}

// A fixer's error is logged on the server; the page gets a fixed message,
// never the error's text.
func TestRemediationErrorSaysNothingOfIt(t *testing.T) {
	f, get := reportFixture(t, testReport())
	f.s.load(testReport(), &fakeFixer{err: errors.New("internal detail /home/someone/secret")})
	code, body := get("/api/v1/fixes/fp-medium/remediation")
	if code != http.StatusInternalServerError || bytes.Contains(body, []byte("secret")) {
		t.Errorf("%d %s", code, body)
	}
	f.s.load(testReport(), &fakeFixer{err: ErrNoFinding})
	if code, _ := get("/api/v1/fixes/fp-medium/remediation"); code != http.StatusNotFound {
		t.Errorf("ErrNoFinding: %d, want 404", code)
	}
}

func TestRemediationNeedsASession(t *testing.T) {
	f, _ := reportFixture(t, testReport())
	f.s.load(testReport(), &fakeFixer{})
	if w := f.do(http.MethodGet, "/api/v1/fixes/fp-medium/remediation", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("without a session: %d, want 401", w.Code)
	}
}
