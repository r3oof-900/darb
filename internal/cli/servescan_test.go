package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/collect/awslive/awsfake"
	"github.com/r3oof-900/darb/internal/progress"
	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

// darb serve's live scans, on the in-memory account and cluster: no test
// reaches AWS or a cluster, and every name is synthetic.

// liveEnv: the fake AWS account and the fake cluster together.
func liveEnv(aws *fakeEnv, k8s *fakeK8s) *Env {
	env := aws.env()
	env.K8s = k8s.env().K8s
	return env
}

// The progress callback only reports: the report, its inputs' digests and
// its JSON are the same, byte for byte, with and without it; and it was
// told something.
func TestProgressChangesNoReport(t *testing.T) {
	root := rootWithConfig(t)
	args := []string{
		"--root", root, "--live-aws", "--aws-profile", "audit", "--aws-region", "us-east-1",
		"--live-k8s", "kind-prod=prod", "--format", "json",
	}
	scan := func(observe *scanObserver) (*schema.Report, []byte) {
		t.Helper()
		var stderr bytes.Buffer
		f, ok := parseScan(args, &stderr)
		if !ok {
			t.Fatal(stderr.String())
		}
		f.observe = observe
		rep, _, code := buildReport(context.Background(), f, &stderr, liveEnv(&fakeEnv{fake: &awsfake.Factory{}}, &fakeK8s{}))
		if rep == nil {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		var out bytes.Buffer
		if err := app.Write(&out, "json", rep); err != nil {
			t.Fatal(err)
		}
		return rep, out.Bytes()
	}
	plain, plainJSON := scan(nil)
	o := &scanObserver{feed: &serve.Feed{}}
	observed, observedJSON := scan(o)
	if !bytes.Equal(plainJSON, observedJSON) {
		t.Fatalf("the report differs with the progress callback:\n%s\n%s", plainJSON, observedJSON)
	}
	var digests []string
	for _, in := range plain.Inputs {
		digests = append(digests, in.Kind+" "+in.Digest)
	}
	var again []string
	for _, in := range observed.Inputs {
		again = append(again, in.Kind+" "+in.Digest)
	}
	if len(digests) != 2 || !slices.Equal(digests, again) || strings.Contains(strings.Join(digests, " "), "  ") {
		t.Fatalf("digests %v and %v", digests, again)
	}
	// 2 global services, 4 in the region, and the cluster.
	if c := o.counts; c.Services != 7 || c.ServicesDone != 7 || c.Calls == 0 || c.Failed != 0 {
		t.Fatalf("progress told %+v", c)
	}
}

// Scan runs the request through buildReport: the names reach the
// connectors as chosen; a connection that fails is the scan's error, with
// what darb scan would print.
func TestLiveScannerScan(t *testing.T) {
	aws := &fakeEnv{fake: &awsfake.Factory{}}
	l := &liveScanner{env: aws.env()}
	rep, _, err := l.Scan(context.Background(), &serve.ScanRequest{AWSProfile: "audit", Regions: []string{"ap-southeast-2"}}, &serve.Feed{})
	if err != nil || rep == nil || len(rep.Inputs) != 1 || rep.Inputs[0].Kind != "aws-live" {
		t.Fatalf("scan: %v %+v", err, rep)
	}
	if aws.profile != "audit" || !slices.Equal(aws.regions, []string{"ap-southeast-2"}) {
		t.Fatalf("connected with %q %v", aws.profile, aws.regions)
	}
	l = &liveScanner{env: (&fakeEnv{err: errors.New("failed to get shared config profile, audit")}).env()}
	if _, _, err := l.Scan(context.Background(), &serve.ScanRequest{AWSProfile: "audit"}, &serve.Feed{}); err == nil ||
		!strings.Contains(err.Error(), "failed to get shared config profile") || !strings.Contains(err.Error(), "(exit 2)") {
		t.Fatalf("a failed connection: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l = &liveScanner{env: aws.env()}
	if _, _, err := l.Scan(ctx, &serve.ScanRequest{AWSProfile: "audit"}, &serve.Feed{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled scan: %v", err)
	}
	// A name is joined to its flag: never read as a flag.
	got := scanArgs(&serve.ScanRequest{AWSProfile: "-x", Regions: []string{"us-east-1"}, K8sContexts: []string{"kind-a"}})
	want := []string{"--format", "json", "--live-aws", "--aws-profile=-x", "--aws-region=us-east-1", "--live-k8s=kind-a"}
	if !slices.Equal(got, want) {
		t.Fatalf("args %v", got)
	}
}

// The sources are names only: the profiles of the AWS config file (never
// the credentials file), its regions and the environment's, and the
// kubeconfig's contexts, nothing of their users.
func TestSourcesAreNamesOnly(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := "AK" + "IA" + strings.Repeat("Q", 16)
	secret := strings.Repeat("Q", 40)
	config := write("config", "# synthetic\n[default]\nregion = us-east-1\n\n[profile audit]\nregion=ap-southeast-2\nrole_arn = arn:aws:iam::111122223333:role/audit\n"+
		"[profile two words]\nregion = us-west-1\n[sso-session corp]\nsso_region = ca-central-1\n[services local]\nregion = sa-east-1\n"+
		"[profile audit]\n[profile odd=name]\n")
	creds := write("credentials", "[only-in-credentials]\naws_access_key_id = "+key+"\naws_secret_access_key = "+secret+"\n")
	kubeconfig := write("kubeconfig", `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster: {server: "https://127.0.0.1:6443"}
users:
- name: u
  user: {token: `+secret+`}
contexts:
- name: kind-b
  context: {cluster: c, user: u}
- name: kind-a
  context: {cluster: c, user: u}
- name: with=equals
  context: {cluster: c, user: u}
current-context: kind-a
`)
	t.Setenv("KUBECONFIG", kubeconfig)
	env := &Env{Getenv: func(k string) string {
		return map[string]string{"AWS_CONFIG_FILE": config, "AWS_SHARED_CREDENTIALS_FILE": creds, "AWS_REGION": "eu-west-3", "AWS_DEFAULT_REGION": "not a region"}[k]
	}}
	src, err := readSources(env, []string{"ca-central-1", "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.AWSProfiles, []string{"default", "audit"}) ||
		!slices.Equal(src.Regions, []string{"ap-southeast-2", "ca-central-1", "eu-west-3", "us-east-1"}) ||
		!slices.Equal(src.K8sContexts, []string{"kind-a", "kind-b"}) {
		t.Fatalf("sources %+v", src)
	}
	out, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"AKIA", secret, "only-in-credentials", "111122223333", "127.0.0.1", "corp"} {
		if strings.Contains(string(out), bad) {
			t.Errorf("the sources hold %q: %s", bad, out)
		}
	}
	// No config file, no kubeconfig: default only (its credentials may be
	// in the credentials file or the environment), no region, no context.
	t.Setenv("KUBECONFIG", filepath.Join(dir, "none"))
	src, err = readSources(&Env{Getenv: func(k string) string {
		return map[string]string{"AWS_CONFIG_FILE": filepath.Join(dir, "none")}[k]
	}}, nil)
	if err != nil || !slices.Equal(src.AWSProfiles, []string{"default"}) || len(src.Regions)+len(src.K8sContexts) != 0 {
		t.Fatalf("no files: %+v %v", src, err)
	}
	// A config file without [default]: default comes first, then its own.
	only := write("config-no-default", "[profile audit]\nregion = us-east-1\n")
	src, err = readSources(&Env{Getenv: func(k string) string {
		return map[string]string{"AWS_CONFIG_FILE": only}[k]
	}}, []string{"ap-southeast-2"})
	if err != nil || !slices.Equal(src.AWSProfiles, []string{"default", "audit"}) || !slices.Equal(src.Regions, []string{"ap-southeast-2", "us-east-1"}) {
		t.Fatalf("no [default]: %+v %v", src, err)
	}
}

// feedRecorder records what a scan observer tells.
type feedRecorder struct {
	mu   sync.Mutex
	done []string // "service failed cancelled"
	logs []string // "code service"
}

func (r *feedRecorder) Phase(string)                          {}
func (r *feedRecorder) ServiceStarted(string, string, string) {}
func (r *feedRecorder) Progress(serve.Progress)               {}

func (r *feedRecorder) ServiceDone(_, service, _ string, failed, cancelled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done = append(r.done, fmt.Sprintf("%s %t %t", service, failed, cancelled))
}

func (r *feedRecorder) Log(l *serve.LogLine) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.logs = append(r.logs, l.Code+" "+l.Service)
}

// A cancel in the middle of a service: the service is cancelled, not done
// with gaps, and no log line speaks of failed calls when none failed. A
// service with a failed call keeps its gaps; one that ends early with no
// failed call and no cancel says it stopped.
func TestCancelInTheMiddleOfAService(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rec := &feedRecorder{}
	o := &scanObserver{feed: rec, ctx: ctx}
	ev := func(kind progress.Kind, service string, ok bool) {
		o.event(&progress.Event{Kind: kind, Source: "aws-live", Service: service, Region: "us-east-1", OK: ok})
	}
	for _, s := range []string{"kms", "s3", "iam"} {
		ev(progress.ServiceStarted, s, true)
	}
	ev(progress.Call, "kms", true)
	ev(progress.ServiceDone, "kms", true)
	ev(progress.Call, "s3", true)
	ev(progress.Call, "iam", false)
	cancel()
	ev(progress.ServiceDone, "s3", false)
	ev(progress.ServiceDone, "iam", false)
	stopped := &scanObserver{feed: rec, ctx: context.Background()}
	stopped.event(&progress.Event{Kind: progress.ServiceDone, Source: "k8s-live", Service: "kubernetes", Region: "kind-a"})
	if want := []string{"kms false false", "s3 false true", "iam true false", "kubernetes true false"}; !slices.Equal(rec.done, want) {
		t.Errorf("services: %v, want %v", rec.done, want)
	}
	want := []string{serve.CodeServiceDone + " kms", serve.CodeCallFailed + " iam", serve.CodeServiceFailedCalls + " iam", serve.CodeServiceStopped + " kubernetes"}
	if !slices.Equal(rec.logs, want) {
		t.Errorf("log: %v, want %v", rec.logs, want)
	}
	if o.counts.Failed != 1 || o.counts.ServicesDone != 3 {
		t.Errorf("counts: %+v", o.counts)
	}
}
