package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/export"
	"github.com/r3oof-900/darb/internal/progress"
	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

// liveScanner runs darb serve's live scans: the scan of darb scan
// --live-aws --aws-profile P --aws-region R... --live-k8s C... --format
// json, through the same flags, defaults and pipeline (buildReport), read
// only. The server checked every name against Sources; the AWS SDK and
// client-go resolve the credentials, which never leave this process.
type liveScanner struct {
	env *Env
	// regions: darb serve --aws-region, regions offered beside the config
	// file's and the environment's.
	regions []string
}

// Sources reads the names (internal/cli/sources.go).
func (l *liveScanner) Sources() (*serve.Sources, error) { return readSources(l.env, l.regions) }

// Scan runs one scan.
func (l *liveScanner) Scan(ctx context.Context, req *serve.ScanRequest, feed *serve.Feed) (*schema.Report, serve.Fixer, error) {
	var stderr bytes.Buffer
	f, ok := parseScan(scanArgs(req), &stderr)
	if !ok {
		return nil, nil, errors.New(strings.TrimSpace(stderr.String()))
	}
	f.observe = &scanObserver{feed: feed, ctx: ctx}
	if req.Keys != nil {
		f.aws.keys = &app.AWSKeys{AccessKeyID: req.Keys.AccessKeyID, SecretAccessKey: req.Keys.SecretAccessKey, SessionToken: req.Keys.SessionToken}
	}
	start := time.Now().UTC()
	rep, fix, code := buildReport(ctx, f, &stderr, l.env)
	if fix != nil {
		fix.src, fix.origin = liveSource(req, start)
		fix.local = req.Local != nil && !req.Local.Empty() && req.AWSProfile == "" && !req.AWSKeys && len(req.K8sContexts) == 0
	}
	if rep == nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("%s (exit %d)", strings.TrimSpace(stderr.String()), code)
	}
	return rep, fix, nil
}

// KeysIdentity is sts:GetCallerIdentity with keys typed into the page,
// with darb scan's default request settings.
func (l *liveScanner) KeysIdentity(ctx context.Context, k *serve.AWSKeys, region string) (account, arn string, err error) {
	keys := &app.AWSKeys{AccessKeyID: k.AccessKeyID, SecretAccessKey: k.SecretAccessKey, SessionToken: k.SessionToken}
	a := &awsFlags{}
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	a.on(fs, false)
	return app.KeysIdentity(ctx, keys, region, app.AWSRequests{AttemptTimeout: a.timeout, MaxAttempts: a.attempts})
}

// liveSource: what an export of a live scan's fix is built on, for its
// files and for the page: the scan's profile, regions and contexts
// (names), collected from its start.
func liveSource(req *serve.ScanRequest, start time.Time) (export.Source, serve.ExportOrigin) {
	var parts []string
	if req.Local != nil && !req.Local.Empty() {
		parts = append(parts, "local files")
	}
	if req.AWSKeys {
		parts = append(parts, "AWS keys entered in the page")
	}
	if req.AWSProfile != "" || req.AWSKeys {
		if req.AWSProfile != "" {
			parts = append(parts, "AWS profile "+req.AWSProfile)
		}
		if len(req.Regions) > 0 {
			parts = append(parts, "regions "+strings.Join(req.Regions, ", "))
		}
	}
	if len(req.K8sContexts) > 0 {
		parts = append(parts, "Kubernetes contexts "+strings.Join(req.K8sContexts, ", "))
	}
	src := export.Source{
		Live: true, Label: "live scan: " + strings.Join(parts, "; "), Collected: start,
		CollectedNote: "when this live scan started: what it read, it read after", Profile: req.AWSProfile,
	}
	o := serve.ExportOrigin{Time: serve.TimeLiveStart, Contexts: req.K8sContexts}
	if req.AWSProfile != "" {
		o.Profile, o.Regions = req.AWSProfile, req.Regions
	}
	if len(req.Regions) > 0 {
		src.Region = req.Regions[0]
	}
	return src, o
}

// scanArgs: the darb scan arguments of a request. Each value is joined to
// its flag with "=", so no name is read as a flag.
func scanArgs(req *serve.ScanRequest) []string {
	args := []string{"--format", "json"}
	if req.Fixes {
		args = append(args, "--fixes")
	}
	args = append(args, localArgs(req.Local)...)
	if req.AWSProfile != "" || req.AWSKeys {
		args = append(args, "--live-aws")
		if req.AWSProfile != "" {
			args = append(args, "--aws-profile="+req.AWSProfile)
		}
		for _, r := range req.Regions {
			args = append(args, "--aws-region="+r)
		}
		for _, r := range req.AssumeRoles {
			args = append(args, "--aws-assume-role="+r)
		}
		if req.ExternalID != "" {
			args = append(args, "--aws-external-id="+req.ExternalID)
		}
	}
	for _, c := range req.K8sContexts {
		args = append(args, "--live-k8s="+c)
	}
	return args
}

// localArgs: the darb scan arguments of a request's local files, below
// their root (the server resolved each).
func localArgs(l *serve.LocalInputs) []string {
	if l == nil || l.Dir == "" {
		return nil
	}
	args := []string{"--root=" + l.Dir}
	for _, x := range []struct {
		flag  string
		paths []string
	}{{"terraform", l.Terraform}, {"k8s", l.K8s}, {"plan", l.Plans}, {"aws-snapshot", l.Snapshots}} {
		for _, p := range x.paths {
			args = append(args, "--"+x.flag+"="+p)
		}
	}
	if l.Config != "" {
		args = append(args, "--config="+l.Config)
	}
	if l.Baseline != "" {
		args = append(args, "--baseline="+l.Baseline)
	}
	return args
}

// scanFeed: what a scan observer tells (serve.Feed).
type scanFeed interface {
	Phase(name string)
	ServiceStarted(source, service, region string)
	ServiceDone(source, service, region string, failed, cancelled bool)
	Log(line *serve.LogLine)
	Progress(p serve.Progress)
}

// scanObserver tells a live scan's feed what buildReport and the
// collectors do. A nil observer (darb scan) does nothing. ctx is the
// scan's: a service that ends once it is cancelled was cancelled, not
// failed.
type scanObserver struct {
	feed   scanFeed
	ctx    context.Context
	mu     sync.Mutex
	counts serve.Progress
	// failed: the failed calls of each service (source|service|region).
	failed map[string]int
}

func (o *scanObserver) phase(name string) {
	if o != nil {
		o.feed.Phase(name)
	}
}

// serviceDone tells the feed a service ended, and logs how. A service cut
// short by a cancel is cancelled: no gap, no failed call, no line (the
// scan's scan_cancelled line follows). "Failed calls" only when some of
// its calls failed.
func (o *scanObserver) serviceDone(e *progress.Event, line *serve.LogLine, failedCalls int) {
	cancelled := !e.OK && o.ctx != nil && o.ctx.Err() != nil && failedCalls == 0
	o.feed.ServiceDone(e.Source, e.Service, e.Region, !e.OK && !cancelled, cancelled)
	if cancelled {
		return
	}
	line.Level, line.Code = serve.LogOK, serve.CodeServiceDone
	if !e.OK {
		line.Level, line.Code = serve.LogWarn, serve.CodeServiceStopped
		if failedCalls > 0 {
			line.Code = serve.CodeServiceFailedCalls
		}
	}
	o.feed.Log(line)
}

// collected is the collectors' progress function; nil for no observer.
func (o *scanObserver) collected() progress.Func {
	if o == nil {
		return nil
	}
	return o.event
}

// event turns a collector's event into the feed's: a service that starts
// or ends, a log line for a service that ends and for a failed call, and
// the counts.
func (o *scanObserver) event(e *progress.Event) {
	key := e.Source + "|" + e.Service + "|" + e.Region
	o.mu.Lock()
	switch e.Kind {
	case progress.ServiceStarted:
		o.counts.Services++
	case progress.ServiceDone:
		o.counts.ServicesDone++
	case progress.Call:
		o.counts.Calls++
		if !e.OK {
			o.counts.Failed++
			if o.failed == nil {
				o.failed = map[string]int{}
			}
			o.failed[key]++
		}
	}
	counts, failedCalls := o.counts, o.failed[key]
	o.mu.Unlock()
	line := serve.LogLine{Service: e.Service, Region: e.Region}
	switch {
	case e.Kind == progress.ServiceStarted:
		o.feed.ServiceStarted(e.Source, e.Service, e.Region)
	case e.Kind == progress.ServiceDone:
		o.serviceDone(e, &line, failedCalls)
	case e.Kind == progress.Call && !e.OK:
		line.Level, line.Code, line.API, line.Detail = serve.LogWarn, serve.CodeCallFailed, e.API, e.Detail
		o.feed.Log(&line)
	}
	o.feed.Progress(counts)
}
