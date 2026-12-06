package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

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
func (l *liveScanner) Scan(ctx context.Context, req *serve.ScanRequest, feed *serve.Feed) (*schema.Report, error) {
	var stderr bytes.Buffer
	f, ok := parseScan(scanArgs(req), &stderr)
	if !ok {
		return nil, errors.New(strings.TrimSpace(stderr.String()))
	}
	f.observe = &scanObserver{feed: feed}
	rep, code := buildReport(ctx, f, &stderr, l.env)
	if rep == nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%s (exit %d)", strings.TrimSpace(stderr.String()), code)
	}
	return rep, nil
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

// event turns a collector's event into the feed's: a service that starts,
// a failed call or a service that ends as a log line, and the counts.
func (o *scanObserver) event(e *progress.Event) {
	where := e.Service
	if e.Region != "" {
		where += " (" + e.Region + ")"
	}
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
	switch {
	case e.Kind == progress.ServiceStarted:
		o.feed.ServiceStarted(e.Source, e.Service, e.Region)
	case e.Kind == progress.ServiceDone && e.OK:
		o.feed.Log(serve.LogOK, where+": done")
	case e.Kind == progress.ServiceDone:
		o.feed.Log(serve.LogWarn, where+": done, with failed calls (coverage gaps in the report)")
	case e.Kind == progress.Call && !e.OK:
		o.feed.Log(serve.LogWarn, where+" "+e.API+": "+e.Detail)
	}
	o.feed.Progress(counts)
}
