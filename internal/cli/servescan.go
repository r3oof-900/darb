package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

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
	f.observe = &scanObserver{feed: feed}
	start := time.Now().UTC()
	rep, fix, code := buildReport(ctx, f, &stderr, l.env)
	if fix != nil {
		fix.src, fix.origin = liveSource(req, start)
	}
	if rep == nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("%s (exit %d)", strings.TrimSpace(stderr.String()), code)
	}
	return rep, fix, nil
}

// liveSource: what an export of a live scan's fix is built on, for its
// files and for the page: the scan's profile, regions and contexts
// (names), collected from its start.
func liveSource(req *serve.ScanRequest, start time.Time) (export.Source, serve.ExportOrigin) {
	var parts []string
	if req.AWSProfile != "" {
		parts = append(parts, "AWS profile "+req.AWSProfile)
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
	if req.AWSProfile != "" {
		args = append(args, "--live-aws", "--aws-profile="+req.AWSProfile)
		for _, r := range req.Regions {
			args = append(args, "--aws-region="+r)
		}
	}
	for _, c := range req.K8sContexts {
		args = append(args, "--live-k8s="+c)
	}
	return args
}

// scanObserver tells a live scan's feed what buildReport and the
// collectors do. A nil observer (darb scan) does nothing.
type scanObserver struct {
	feed   *serve.Feed
	mu     sync.Mutex
	counts serve.Progress
}

func (o *scanObserver) phase(name string) {
	if o != nil {
		o.feed.Phase(name)
	}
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
		}
	}
	counts := o.counts
	o.mu.Unlock()
	line := serve.LogLine{Service: e.Service, Region: e.Region}
	switch {
	case e.Kind == progress.ServiceStarted:
		o.feed.ServiceStarted(e.Source, e.Service, e.Region)
	case e.Kind == progress.ServiceDone:
		o.feed.ServiceDone(e.Source, e.Service, e.Region, !e.OK)
		line.Level, line.Code = serve.LogOK, serve.CodeServiceDone
		if !e.OK {
			line.Level, line.Code = serve.LogWarn, serve.CodeServiceFailedCalls
		}
		o.feed.Log(&line)
	case e.Kind == progress.Call && !e.OK:
		line.Level, line.Code, line.API, line.Detail = serve.LogWarn, serve.CodeCallFailed, e.API, e.Detail
		o.feed.Log(&line)
	}
	o.feed.Progress(counts)
}
