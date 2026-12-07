package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/r3oof-900/darb/internal/collect/awslive/awsfake"
	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

// firstPath: the fingerprint of the report's first path finding.
func firstPath(t *testing.T, rep *schema.Report) string {
	t.Helper()
	for i := range rep.Findings {
		if rep.Findings[i].Kind == "path" {
			return rep.Findings[i].Fingerprint
		}
	}
	t.Fatal("the report has no path finding")
	return ""
}

// darb serve --snapshot remediates on demand as scan --fixes does: both
// levels run on the snapshot (8.6a: a user's inline policy, put with
// put-user-policy). A finding is remediated once.
func TestServeSnapshotFixOnDemand(t *testing.T) {
	t.Parallel()
	rep, x, code := snapshotReport(t.Context(), fixtures+"32_tag_value_classes/vulnerable/snapshot", io.Discard, &Env{log: newLogger(io.Discard, globals{logFormat: "text"})})
	if rep == nil {
		t.Fatalf("exit %d", code)
	}
	authz := fixtures + "32_tag_value_classes/vulnerable/snapshot/111122223333/iam/get-account-authorization-details.json"
	original, err := os.ReadFile(authz)
	if err != nil {
		t.Fatal(err)
	}
	fp := firstPath(t, rep)
	rem, err := x.Fix(t.Context(), fp)
	if err != nil {
		t.Fatal(err)
	}
	if len(rem.Fixes) == 0 || !rem.Fixes[0].VerifiedInMemory || !rem.Fixes[0].VerifiedOnFiles {
		t.Fatalf("verified on both levels: %+v", rem)
	}
	if p := rem.Fixes[0].Policies; len(p) != 1 || !strings.HasPrefix(p[0].Note, "apply with aws iam put-user-policy --user-name reports ") {
		t.Errorf("the user's inline policy: %+v", p)
	}
	if again, _ := x.Fix(t.Context(), fp); again != rem {
		t.Error("a finding is remediated once")
	}
	if _, err := x.Fix(t.Context(), "0000"); !errors.Is(err, serve.ErrNoFinding) {
		t.Errorf("an unknown fingerprint: %v", err)
	}
	// Level 2 patched a copy: the snapshot, outside the scan root, is as it was.
	if now, err := os.ReadFile(authz); err != nil || !bytes.Equal(now, original) {
		t.Errorf("the snapshot changed: %v", err)
	}
}

// A live scan's report comes with its fixer, and using it calls nothing:
// level 2 does not run on live data (internal/app's
// TestLiveFixIsVerifiedInTheModelOnly; the fake account has no path).
func TestServeLiveScanHasAFixerThatCallsNothing(t *testing.T) {
	t.Parallel()
	fake := &awsfake.Factory{}
	l := &liveScanner{env: (&fakeEnv{fake: fake}).env()}
	_, fix, err := l.Scan(context.Background(), &serve.ScanRequest{AWSProfile: "audit", Regions: []string{"us-east-1"}}, &serve.Feed{})
	if err != nil || fix == nil {
		t.Fatalf("a fixer with the report: %v %v", fix, err)
	}
	before := slices.Clone(fake.Calls())
	if _, err := fix.Fix(context.Background(), "0000"); !errors.Is(err, serve.ErrNoFinding) {
		t.Errorf("an unknown fingerprint: %v", err)
	}
	if after := fake.Calls(); !slices.Equal(before, after) {
		t.Errorf("the fixer called the account: %d calls before, %d after", len(before), len(after))
	}
}

// 8.6c: darb serve --snapshot S --out S/x is refused: an export is never
// written inside the snapshot served.
func TestServeOutInsideTheSnapshotIsRefused(t *testing.T) {
	t.Parallel()
	snap := t.TempDir()
	if err := os.Mkdir(snap+"/out", 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run(t, "serve", "--snapshot", snap, "--out", snap+"/out", "--no-browser")
	if code != ExitUsage || !strings.Contains(errOut, "inside the snapshot") {
		t.Errorf("exit %d: %s", code, errOut)
	}
}

// The fixer gives a fix to export with what it is built on: the
// snapshot's path and its manifest's modification time, said to be that.
func TestServeSnapshotFixToExport(t *testing.T) {
	t.Parallel()
	dir := fixtures + "32_tag_value_classes/vulnerable/snapshot"
	rep, x, code := snapshotReport(t.Context(), dir, io.Discard, &Env{log: newLogger(io.Discard, globals{logFormat: "text"})})
	if rep == nil {
		t.Fatalf("exit %d", code)
	}
	if o := x.ExportOrigin(); o.Snapshot != dir || o.Time != serve.TimeFromManifest || o.Profile != "" {
		t.Errorf("origin: %+v", o)
	}
	fp := firstPath(t, rep)
	in, err := x.ExportInput(t.Context(), fp, 0)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir + "/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if in.Source.Live || in.Source.Label != dir || !in.Source.Collected.Equal(fi.ModTime().UTC()) ||
		!strings.Contains(in.Source.CollectedNote, "manifest.json was last modified") {
		t.Errorf("source: %+v", in.Source)
	}
	if in.AllowRevoke || len(in.Fix.Policies) != 1 || in.Fix.Policies[0].OwnerName != "reports" {
		t.Errorf("fix: %+v", in.Fix)
	}
	if _, err := x.ExportInput(t.Context(), fp, 99); !errors.Is(err, serve.ErrNoFix) {
		t.Errorf("fix 99: %v, want ErrNoFix", err)
	}
	if _, err := x.ExportInput(t.Context(), "0000", 0); !errors.Is(err, serve.ErrNoFinding) {
		t.Errorf("an unknown fingerprint: %v, want ErrNoFinding", err)
	}
}

// A live scan's source: its names, its start, live.
func TestLiveSource(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	src, o := liveSource(&serve.ScanRequest{AWSProfile: "audit", Regions: []string{"us-east-1", "us-west-2"}, K8sContexts: []string{"kind-a"}}, start)
	if o.Snapshot != "" || o.Profile != "audit" || strings.Join(o.Regions, ",") != "us-east-1,us-west-2" ||
		strings.Join(o.Contexts, ",") != "kind-a" || o.Time != serve.TimeLiveStart {
		t.Errorf("origin: %+v", o)
	}
	if !src.Live || src.Profile != "audit" || src.Region != "us-east-1" || !src.Collected.Equal(start) ||
		src.Label != "live scan: AWS profile audit; regions us-east-1, us-west-2; Kubernetes contexts kind-a" {
		t.Errorf("%+v", src)
	}
}
