package cli

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"slices"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/export"
	"github.com/r3oof-900/darb/internal/serve"
	"github.com/r3oof-900/darb/pkg/schema"
)

// The commands darb serve's page runs (serve.Tools, serve.Patcher): each
// calls what the command calls here, with the command's defaults.

// Doctor is darb doctor [--probe-aws --aws-profile P] [--probe-k8s C].
func (l *liveScanner) Doctor(ctx context.Context, probeAWS bool, profile, probeK8s string) []serve.DoctorCheck {
	home, _ := os.UserHomeDir()
	checks := app.Doctor(ctx, &app.DoctorOptions{
		Getenv: l.env.getenv, Exists: l.env.exists, Home: home,
		ProbeAWS: probeAWS, AWSProfile: profile, AWS: l.env.AWS,
		ProbeK8s: probeK8s, K8s: l.env.K8s.Kubeconfig,
	})
	out := make([]serve.DoctorCheck, 0, len(checks))
	for _, c := range checks {
		out = append(out, serve.DoctorCheck{Name: c.Name, Status: c.Status, Detail: c.Detail})
	}
	return out
}

// WriteReport is darb scan --format F --lang L's writer.
func (l *liveScanner) WriteReport(w io.Writer, format, lang string, rep *schema.Report) error {
	return app.WriteLang(w, format, lang, rep)
}

// ExplainTemplate is darb explain FINGERPRINT without --llm: the template
// explanation, in lang, of a copy of the finding (rep stays as it is).
func (l *liveScanner) ExplainTemplate(rep *schema.Report, fingerprint, lang string) (*schema.Explanation, error) {
	cp := *rep
	cp.Findings = slices.Clone(rep.Findings)
	f, err := app.ExplainFinding(context.Background(), &cp, fingerprint, nil, app.ExplainSettings{Language: lang})
	if err != nil {
		return nil, err
	}
	return f.Explanation, nil
}

// Compare is darb scan --baseline's comparison.
func (l *liveScanner) Compare(cur, prev *schema.Report) *serve.Comparison {
	c := app.CompareReports(cur, prev)
	return &serve.Comparison{New: c.New, Unchanged: c.Unchanged, Resolved: c.Resolved}
}

// Collect is darb collect-snapshot --out DIR with the request's profile
// or keys, regions and roles (the same flags and defaults), telling feed
// the collection's progress.
func (l *liveScanner) Collect(ctx context.Context, req *serve.ScanRequest, dir string, feed *serve.Feed) (*serve.Collected, error) {
	a := &awsFlags{}
	fs := flag.NewFlagSet("collect-snapshot", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a.on(fs, false)
	if err := fs.Parse(awsArgs(req)); err != nil {
		return nil, err
	}
	if req.Keys != nil {
		a.keys = &app.AWSKeys{AccessKeyID: req.Keys.AccessKeyID, SecretAccessKey: req.Keys.SecretAccessKey, SessionToken: req.Keys.SessionToken}
	}
	obs := &scanObserver{feed: feed, ctx: ctx}
	obs.phase(serve.PhaseConnect)
	opts, err := a.options(ctx, l.env)
	if err != nil {
		return nil, err
	}
	opts.Progress = obs.collected()
	obs.phase(serve.PhaseCollect)
	res, err := app.CollectSnapshot(ctx, opts, dir, false)
	if err != nil {
		return nil, err
	}
	return &serve.Collected{Accounts: res.Accounts, Calls: res.Calls, Failed: len(res.Failed)}, nil
}

// awsArgs: the AWS flags of a request (collect-snapshot's and scan's).
func awsArgs(req *serve.ScanRequest) []string {
	var args []string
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
	return args
}

var errNoPatch = errors.New("this fix changes no scanned file (a snapshot or live policy: export the policy steps instead)")

// Patch: darb remediate's patch of the finding, and why --write would
// refuse it (refuseWrite without --allow-revoke or --force).
func (x *fixer) Patch(ctx context.Context, fp string) (*serve.FilePatch, error) {
	r, err := x.remediate(ctx, fp)
	if err != nil {
		return nil, err
	}
	if r.Patch == nil || len(r.Patch.Files) == 0 {
		return nil, errNoPatch
	}
	p := &serve.FilePatch{Diff: r.Patch.Diff(), Accepted: r.Accepted()}
	for _, f := range r.Patch.Files {
		p.Files = append(p.Files, export.File{Path: f.Path, Data: f.After})
		p.Paths = append(p.Paths, f.Path)
	}
	p.Refused = x.refusal(r)
	return p, nil
}

// refusal: why remediate --write would not write r.
func (x *fixer) refusal(r *app.Remediation) string {
	if !r.Accepted() {
		return "the fix is not verified on both levels (the model and the patched files rescanned): remediate --write writes only a verified fix"
	}
	if x.in == nil || !x.local {
		return "the fix's files are not the files of a local scan: write a copy instead"
	}
	return refuseWrite(r, x.in.Root, false, false)
}

// Apply is darb remediate --write: the same refusals, then the same
// writer (each file only if it is still as scanned).
func (x *fixer) Apply(ctx context.Context, fp string) ([]string, error) {
	r, err := x.remediate(ctx, fp)
	if err != nil {
		return nil, err
	}
	if r.Patch == nil || len(r.Patch.Files) == 0 {
		return nil, errNoPatch
	}
	if why := x.refusal(r); why != "" {
		return nil, errors.New(why)
	}
	return app.WritePatch(x.in.Root, r.Patch)
}

// Graph is darb graph --format F of the scan.
func (x *fixer) Graph(w io.Writer, format string) error { return app.WriteGraph(w, format, x.a) }
