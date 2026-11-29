package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/collect/awslive"
	"github.com/r3oof-900/darb/internal/collect/awslive/awsfake"
)

// fakeEnv connects to the in-memory account; it records the profile and
// regions it was asked for.
type fakeEnv struct {
	fake     *awsfake.Factory
	err      error
	profile  string
	regions  []string
	requests app.AWSRequests
}

func (e *fakeEnv) env() *Env {
	return &Env{AWS: func(_ context.Context, profile string, regions []string, so app.AWSRequests) (awslive.Factory, []string, error) {
		e.profile, e.regions, e.requests = profile, regions, so
		if e.err != nil {
			return nil, nil, e.err
		}
		if len(regions) == 0 {
			regions = []string{"eu-west-1"} // "the profile's region"
		}
		return e.fake, regions, nil
	}}
}

func runEnv(t *testing.T, e *fakeEnv, args ...string) (code ExitCode, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = RunWith(context.Background(), args, &out, &errOut, e.env())
	return code, out.String(), errOut.String()
}

func TestScanLiveAWS(t *testing.T) {
	e := &fakeEnv{fake: &awsfake.Factory{}}
	code, out, errOut := runEnv(t, e, "scan", "--root", t.TempDir(), "--live-aws", "--aws-profile", "audit", "--aws-region", "eu-west-1", "--aws-region", "us-east-1")
	// DarbExampleNotInSnapshot is not in the managed policy snapshot: a gap, so 3.
	if code != ExitIncomplete || !strings.Contains(out, "WARNING: managed policy snapshot is incomplete: run tools/refresh-managed-policies") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if e.profile != "audit" || !slices.Equal(e.regions, []string{"eu-west-1", "us-east-1"}) {
		t.Fatalf("connected with profile %q regions %v", e.profile, e.regions)
	}
	if !slices.Contains(e.fake.Calls(), "us-east-1 ListKeys") {
		t.Fatalf("the second region was not collected: %v", e.fake.Calls())
	}
}

func TestCollectSnapshotThenScan(t *testing.T) {
	root := t.TempDir()
	e := &fakeEnv{fake: &awsfake.Factory{}}
	code, out, errOut := runEnv(t, e, "collect-snapshot", "--out", filepath.Join(root, "snap"))
	if code != ExitOK || !strings.Contains(out, "1 account(s) (111122223333)") || !strings.Contains(out, ", 0 failed") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, _ = runEnv(t, &fakeEnv{err: errors.New("must not connect")}, "scan", "--root", root, "--aws-snapshot", "snap")
	if code != ExitIncomplete || !strings.Contains(out, "WARNING: managed policy snapshot is incomplete") || !strings.Contains(out, "1 inputs collected") {
		t.Fatalf("scan of the snapshot: exit %d\n%s", code, out)
	}
	// The directory exists now: refused before connecting.
	e2 := &fakeEnv{fake: &awsfake.Factory{}}
	if code, _, errOut := runEnv(t, e2, "collect-snapshot", "--out", filepath.Join(root, "snap")); code != ExitUsage || !strings.Contains(errOut, "exists") || e2.fake.Calls() != nil {
		t.Fatalf("existing directory: exit %d %q, calls %v", code, errOut, e2.fake.Calls())
	}
}

func TestCollectSnapshotWithFailures(t *testing.T) {
	root := t.TempDir()
	e := &fakeEnv{fake: &awsfake.Factory{Fail: map[string]error{"GetKeyPolicy k1": awsfake.Denied("AccessDeniedException")}}}
	code, out, _ := runEnv(t, e, "collect-snapshot", "--out", filepath.Join(root, "snap"))
	if code != ExitIncomplete || !strings.Contains(out, "1 failed") || !strings.Contains(out, "access-denied 111122223333 kms:GetKeyPolicy k1") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	manifest, err := os.ReadFile(filepath.Join(root, "snap", "manifest.json")) //nolint:gosec // G304: the test's temporary directory.
	if err != nil || !strings.Contains(string(manifest), `"status": "AccessDenied"`) {
		t.Fatalf("manifest: %v\n%s", err, manifest)
	}
	// Nothing collected: no bundle.
	e = &fakeEnv{fake: &awsfake.Factory{Fail: map[string]error{"GetCallerIdentity": awsfake.Denied("AccessDenied")}}}
	if code, _, errOut := runEnv(t, e, "collect-snapshot", "--out", filepath.Join(root, "none")); code != ExitIncomplete || !strings.Contains(errOut, "no account could be collected") {
		t.Fatalf("nothing collected: exit %d %q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(root, "none")); err == nil {
		t.Fatal("a bundle was written for nothing")
	}
}

// Item 16: IAM denied. The other services are still collected, the bundle
// is written with the failed call in its manifest, and the exit code is 3.
func TestCollectSnapshotIAMDenied(t *testing.T) {
	root := t.TempDir()
	e := &fakeEnv{fake: &awsfake.Factory{Fail: map[string]error{"GetAccountAuthorizationDetails": awsfake.Denied("AccessDenied")}}}
	code, out, errOut := runEnv(t, e, "collect-snapshot", "--out", filepath.Join(root, "snap"))
	if code != ExitIncomplete || !strings.Contains(out, "1 failed") || !strings.Contains(out, "access-denied 111122223333 iam:GetAccountAuthorizationDetails") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if !slices.Contains(e.fake.Calls(), "eu-west-1 ListKeys") || !slices.Contains(e.fake.Calls(), "eu-west-1 ListBuckets") {
		t.Fatalf("the other services were not collected: %v", e.fake.Calls())
	}
	manifest, err := os.ReadFile(filepath.Join(root, "snap", "manifest.json")) //nolint:gosec // G304: the test's temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"api": "GetAccountAuthorizationDetails"`, `"status": "AccessDenied"`, `"api": "ListKeys"`} {
		if !strings.Contains(string(manifest), want) {
			t.Fatalf("manifest has no %s:\n%s", want, manifest)
		}
	}
	// The partial bundle scans: IAM is a coverage gap, not a clean result.
	code, out, _ = runEnv(t, &fakeEnv{err: errors.New("must not connect")}, "scan", "--root", root, "--aws-snapshot", "snap")
	if code != ExitIncomplete || !strings.Contains(out, "1 inputs collected") {
		t.Fatalf("scan of the partial snapshot: exit %d\n%s", code, out)
	}
}

// hanging: DescribeCluster waits for its context, so only the overall
// timeout ends the collection.
func hanging() *fakeEnv {
	return &fakeEnv{fake: &awsfake.Factory{Hang: map[string]bool{"DescribeCluster": true}}}
}

// Item 16: the overall timeout writes a complete partial bundle whose
// manifest names every unfinished call as a timeout; exit 3. The request
// settings reach the clients.
func TestCollectSnapshotOverallTimeout(t *testing.T) {
	root := t.TempDir()
	e := hanging()
	code, out, errOut := runEnv(t, e, "collect-snapshot", "--out", filepath.Join(root, "snap"),
		"--aws-timeout", "300ms", "--aws-call-timeout", "7s", "--aws-max-attempts", "2")
	if code != ExitIncomplete || !strings.Contains(out, "2 failed") ||
		!strings.Contains(out, "timeout 111122223333 eks:DescribeCluster") || !strings.Contains(out, "eks:ListPodIdentityAssociations") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if e.requests != (app.AWSRequests{AttemptTimeout: 7 * time.Second, MaxAttempts: 2}) {
		t.Fatalf("request settings %+v", e.requests)
	}
	manifest, err := os.ReadFile(filepath.Join(root, "snap", "manifest.json")) //nolint:gosec // G304: the test's temporary directory.
	if err != nil || strings.Count(string(manifest), `"status": "Timeout"`) != 2 {
		t.Fatalf("manifest: %v\n%s", err, manifest)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("left in the parent: %v", entries)
	}
	code, out, _ = runEnv(t, &fakeEnv{err: errors.New("must not connect")}, "scan", "--root", root, "--aws-snapshot", "snap")
	if code != ExitIncomplete || !strings.Contains(out, "WARNING: coverage of 111122223333 eks eu-west-1") {
		t.Fatalf("scan of the partial bundle: exit %d\n%s", code, out)
	}
}

// Item 16: scan --live-aws on the overall timeout: partial results, the
// gaps named, exit 3.
func TestScanLiveOverallTimeout(t *testing.T) {
	code, out, errOut := runEnv(t, hanging(), "scan", "--root", t.TempDir(), "--live-aws", "--aws-timeout", "300ms")
	if code != ExitIncomplete || !strings.Contains(out, "WARNING: coverage of 111122223333 eks eu-west-1") || !strings.Contains(out, "1 inputs collected") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
}

// Item 16: Ctrl-C (the ctx cancelled) during the collection leaves no
// directory, neither the bundle nor a temporary one.
func TestCollectSnapshotInterrupted(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	var out, errOut bytes.Buffer
	code := RunWith(ctx, []string{"collect-snapshot", "--out", filepath.Join(root, "snap")}, &out, &errOut, hanging().env())
	if code != ExitIncomplete || !strings.Contains(errOut.String(), "context canceled") {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errOut.String())
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("an interrupted collection left %v", entries)
	}
}

// Item 16: a directory without manifest.json is not a bundle: exit 2, and
// the message says why. --force replaces only a bundle.
func TestSnapshotManifestAndForce(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "half", "111122223333"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runEnv(t, &fakeEnv{err: errors.New("must not connect")}, "scan", "--root", root, "--aws-snapshot", "half")
	if code != ExitUsage || !strings.Contains(errOut, "has no manifest.json") {
		t.Fatalf("no manifest: exit %d %q", code, errOut)
	}
	e := &fakeEnv{fake: &awsfake.Factory{}}
	if code, _, errOut := runEnv(t, e, "collect-snapshot", "--out", filepath.Join(root, "half"), "--force"); code != ExitUsage || !strings.Contains(errOut, "not a darb snapshot bundle") || e.fake.Calls() != nil {
		t.Fatalf("--force on a directory that is not a bundle: exit %d %q", code, errOut)
	}
	snap := filepath.Join(root, "snap")
	if code, out, _ := runEnv(t, &fakeEnv{fake: &awsfake.Factory{}}, "collect-snapshot", "--out", snap); code != ExitOK {
		t.Fatalf("first: exit %d %s", code, out)
	}
	if code, out, errOut := runEnv(t, &fakeEnv{fake: &awsfake.Factory{}}, "collect-snapshot", "--out", snap, "--force"); code != ExitOK || !app.IsSnapshot(snap) {
		t.Fatalf("--force on a bundle: exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestLiveUsageErrors(t *testing.T) {
	root := t.TempDir()
	for name, args := range map[string][]string{
		"no --out":            {"collect-snapshot"},
		"extra argument":      {"collect-snapshot", "--out", filepath.Join(root, "x"), "extra"},
		"zero concurrency":    {"scan", "--root", root, "--live-aws", "--aws-concurrency", "0"},
		"bad timeout":         {"collect-snapshot", "--out", filepath.Join(root, "y"), "--aws-call-timeout", "-1s"},
		"zero attempts":       {"collect-snapshot", "--out", filepath.Join(root, "y"), "--aws-max-attempts", "0"},
		"zero overall":        {"scan", "--root", root, "--live-aws", "--aws-timeout", "0s"},
		"remediate live":      {"remediate", "--root", root, "--live-aws", "0000000000000000000000000000000000000000000000000000000000000000"},
		"old --snapshot flag": {"scan", "--root", root, "--snapshot", "s"},
	} {
		if code, _, _ := runEnv(t, &fakeEnv{fake: &awsfake.Factory{}}, args...); code != ExitUsage {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	e := &fakeEnv{err: errors.New("failed to get shared config profile, nope")}
	if code, _, errOut := runEnv(t, e, "scan", "--root", root, "--live-aws", "--aws-profile", "nope"); code != ExitUsage || !strings.Contains(errOut, "shared config profile") {
		t.Fatalf("connection error: exit %d %q", code, errOut)
	}
}
