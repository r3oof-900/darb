package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/classify"
	"github.com/r3oof-900/darb/internal/config"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/patch"
	"github.com/r3oof-900/darb/internal/remediate"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/safeio"
	"github.com/r3oof-900/darb/internal/verify"
)

// Remediation is one fix of a finding, verified on both levels (DESIGN.md
// §9): the first in the output order, with the finding's other strategies
// in Others (DESIGN.md §9.2: a verified root-cause fix first; otherwise the
// mitigation first, the root cause as an unverified suggestion, and Note).
type Remediation struct {
	Finding *rules.Finding
	Plan    *remediate.Plan
	Others  []*Remediation
	Note    string
	// Memory is the level-1 verification (the model), Files the level-2
	// one (the patch rescanned from scratch); a fix is accepted only when
	// both are OK.
	Memory verify.Outcome
	Files  verify.Outcome
	Patch  *patch.Result
}

// Accepted reports whether the fix is verified on both levels.
func (r *Remediation) Accepted() bool { return r.Memory.OK && r.Files.OK }

// resultOf is what verification compares of an analysis.
func resultOf(a *Analysis) *verify.Result {
	r := &verify.Result{Findings: map[string]string{}, Intended: map[string]string{}, ExitCode: a.ExitCode}
	for i := range a.Findings {
		r.Findings[a.Findings[i].Fingerprint] = a.Findings[i].Factors.Severity
	}
	for _, ia := range a.IntendedAccess {
		r.Intended[ia.Principal+" "+ia.Action+" "+ia.Resource] = ia.Status
	}
	return r
}

// findFinding: the finding with a fingerprint (or a unique prefix of one).
func findFinding(a *Analysis, fp string) (*rules.Finding, error) {
	var found *rules.Finding
	for i := range a.Findings {
		if strings.HasPrefix(a.Findings[i].Fingerprint, fp) {
			if found != nil {
				return nil, fmt.Errorf("fingerprint prefix %q matches more than one finding", fp)
			}
			found = &a.Findings[i]
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no finding has fingerprint %q", fp)
	}
	return found, nil
}

// analyzer re-runs the analysis on a changed inventory (level 1): the same
// gaps and inputs, the entry points of the new inventory.
func analyzer(l *Loaded, cfg *config.Config, failOn string) verify.Analyzer {
	return func(inv *model.Inventory) (*verify.Result, error) {
		changed := *l
		changed.Inventory = inv
		changed.EntryPoints = classify.EntryPoints(inv, *cfg.ThreatModel.AssumeCompromised)
		a, err := Analyze(&changed, cfg, failOn)
		if err != nil {
			return nil, err
		}
		return resultOf(a), nil
	}
}

// Remediate plans, patches and verifies on both levels every strategy of
// the remediation of the finding with fingerprint fp, and orders them.
func Remediate(ctx context.Context, in *Inputs, l *Loaded, a *Analysis, fp string) (*Remediation, error) {
	f, err := findFinding(a, fp)
	if err != nil {
		return nil, err
	}
	plans := remediate.ForFinding(&remediate.Input{Inventory: l.Inventory, Graph: a.AccessGraph, Intended: a.intended}, f)
	fixes := make([]*Remediation, 0, len(plans))
	for _, p := range plans {
		r := &Remediation{Finding: f, Plan: p}
		switch {
		case len(p.Changes) == 0 && len(p.Missing) > 0:
			r.Memory = verify.Outcome{Reasons: []string{"the finding is not confirmed: no patch until it is decided"}}
		case len(p.Changes) == 0 && len(p.Pending) > 0:
			r.Memory = verify.Outcome{Reasons: []string{"resolve the unknowns listed, then rescan: no known step to apply before"}}
		case p.NoFix:
			r.Memory = verify.Outcome{Reasons: []string{"no fix within the constraints (intended access, uncuttable edges)"}}
		case p.Suggestion != "":
			r.Memory = verify.Outcome{Reasons: []string{"a suggestion, not verified: no declared intended access uses the grant"}}
		default:
			r.Memory = verify.InMemory(l.Inventory, resultOf(a), p, analyzer(l, in.Config, DefaultFailOn))
		}
		if err := finishFix(ctx, in, l, r); err != nil {
			return nil, err
		}
		fixes = append(fixes, r)
	}
	return order(fixes), nil
}

// NoteLiveNotRescanned is why level 2 does not run on live data: the fix
// is verified in darb's model only.
const NoteLiveNotRescanned = "not run: a live scan has no files to patch and rescan; verified in darb's model only"

// NoteIntended is the advice given with an unverified root cause.
const NoteIntended = "declare intended_access to get a verified root-cause fix"

// order: a verified root-cause fix first; otherwise the mitigation first,
// with the root cause after it as an unverified suggestion, and the advice.
func order(fixes []*Remediation) *Remediation {
	if len(fixes) == 1 {
		return fixes[0]
	}
	root, mitigation := fixes[0], fixes[1]
	if root.Accepted() {
		root.Others = []*Remediation{mitigation}
		return root
	}
	mitigation.Others = []*Remediation{root}
	mitigation.Note = NoteIntended
	return mitigation
}

// verifyPlan verifies a given plan for a finding on both levels (the plan
// need not be the generated one: a test can check any candidate).
func verifyPlan(ctx context.Context, in *Inputs, l *Loaded, a *Analysis, plan *remediate.Plan) (*Remediation, error) {
	f, err := findFinding(a, plan.Fingerprint)
	if err != nil {
		return nil, err
	}
	r := &Remediation{Finding: f, Plan: plan}
	r.Memory = verify.InMemory(l.Inventory, resultOf(a), plan, analyzer(l, in.Config, DefaultFailOn))
	return r, finishFix(ctx, in, l, r)
}

// finishFix renders the patch of a plan verified in memory and runs level 2.
func finishFix(ctx context.Context, in *Inputs, l *Loaded, r *Remediation) error {
	if !r.Memory.OK {
		r.Files = verify.Outcome{Reasons: []string{"not run: the in-memory verification did not pass"}}
		return nil
	}
	var edits []remediate.Edit
	for i := range r.Plan.Changes {
		edits = append(edits, r.Plan.Changes[i].Edits...)
	}
	configs := slices.Clone(in.TerraformDirs)
	for _, p := range in.TerraformPlans {
		if p.ConfigDir != "" {
			configs = append(configs, p.ConfigDir)
		}
	}
	var err error
	r.Patch, err = patch.Render(l.Inventory, edits, &rootSource{in: in}, &patch.Options{Snapshots: in.AWSSnapshots, ConfigDirs: configs})
	if err != nil {
		return err
	}
	r.Files = rescan(ctx, in, r)
	return nil
}

// rescan is level 2: the inputs are copied to a temporary directory outside
// the scan root, the patch is applied there, and the scan runs again from
// parsing on.
func rescan(ctx context.Context, in *Inputs, r *Remediation) verify.Outcome {
	switch {
	case in.AWSLive != nil || len(in.K8sLive) > 0:
		// Rescanning would collect the account or cluster again, unchanged:
		// a live scan has no files to patch.
		return verify.Outcome{Reasons: []string{NoteLiveNotRescanned}}
	case !r.Patch.Complete():
		return verify.Outcome{Reasons: append([]string{"the patch is incomplete (TODO)"}, r.Patch.TODO...)}
	case len(in.TerraformPlans) > 0 && slices.ContainsFunc(r.Patch.Files, func(f patch.FileChange) bool { return strings.HasSuffix(f.Path, ".tf") }):
		return verify.Outcome{Reasons: []string{"the scan reads a Terraform plan: the patched configuration needs a new plan (terraform plan) before it can be rescanned"}}
	}
	dir, err := os.MkdirTemp("", "darb-verify-*")
	if err != nil {
		return verify.Outcome{Reasons: []string{err.Error()}}
	}
	defer func() { _ = os.RemoveAll(dir) }()
	snaps, cerr := copyInputs(in, dir)
	if cerr != nil {
		return verify.Outcome{Reasons: []string{"copying the inputs: " + cerr.Error()}}
	}
	for _, f := range slices.Concat(r.Patch.Files, r.Patch.Snapshot) {
		target := f.Path
		if s, rel, ok := snapshotOf(in, f.Path); ok {
			target = path.Join(snaps[s], rel)
		}
		if !filepath.IsLocal(filepath.FromSlash(target)) {
			return verify.Outcome{Reasons: []string{"not run: " + f.Path + " is outside the scan root"}}
		}
		if werr := os.WriteFile(filepath.Join(dir, filepath.FromSlash(target)), f.After, 0o600); werr != nil {
			return verify.Outcome{Reasons: []string{werr.Error()}}
		}
	}
	copied := *in
	copied.Root = dir
	copied.AWSSnapshots = nil
	for _, s := range in.AWSSnapshots {
		copied.AWSSnapshots = append(copied.AWSSnapshots, snaps[s])
	}
	l, err := Load(ctx, &copied)
	if err != nil {
		return verify.Outcome{Reasons: []string{"rescan: " + err.Error()}}
	}
	a, err := Analyze(l, in.Config, DefaultFailOn)
	if err != nil {
		return verify.Outcome{Reasons: []string{"rescan: " + err.Error()}}
	}
	files := resultOf(a)
	reasons := verify.Same(r.Memory.After, files)
	return verify.Outcome{OK: len(reasons) == 0, Reasons: reasons, After: files}
}

// copyInputs copies the scanned inputs (and only them) to dir, keeping
// their paths relative to the root. A snapshot is named by the user and
// may be anywhere (safeio.ResolveNamed): each is copied to a directory of
// its own in dir, whose name copyInputs returns by the snapshot's path as
// given.
func copyInputs(in *Inputs, dir string) (map[string]string, error) {
	for _, p := range inputPaths(in) {
		err := filepath.WalkDir(filepath.Join(in.Root, filepath.FromSlash(p)), func(file string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return copyEntry(in.Root, dir, file, d)
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	snaps := map[string]string{}
	for i, s := range in.AWSSnapshots {
		base, err := safeio.ResolveNamed(in.Root, s)
		if err != nil {
			return nil, err
		}
		name := fmt.Sprintf("darb-snapshot-%d", i)
		into := filepath.Join(dir, name)
		err = filepath.WalkDir(base, func(file string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return copyEntry(base, into, file, d)
		})
		if err != nil {
			return nil, err
		}
		snaps[s] = name
	}
	return snaps, nil
}

// snapshotOf: the snapshot of the input a path of the patch is in (the
// patch names a snapshot's file by the snapshot's path as given, then the
// file's within it), and the file's path within it.
func snapshotOf(in *Inputs, p string) (snap, rel string, ok bool) {
	for _, s := range in.AWSSnapshots {
		if r, found := strings.CutPrefix(p, path.Clean(s)+"/"); found {
			return s, r, true
		}
	}
	return "", "", false
}

func inputPaths(in *Inputs) []string {
	var paths []string
	for _, p := range in.TerraformPlans {
		paths = append(paths, p.Path)
		if p.ConfigDir != "" {
			paths = append(paths, p.ConfigDir)
		}
	}
	paths = append(paths, in.TerraformDirs...)
	for _, k := range in.K8sDirs {
		paths = append(paths, k.Path)
	}
	return paths // snapshots: copyInputs copies them apart
}

// copyEntry copies one walked entry of root into dir.
func copyEntry(root, dir, file string, d fs.DirEntry) error {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		return err
	}
	target := filepath.Join(dir, rel)
	if d.IsDir() {
		return os.MkdirAll(target, 0o750)
	}
	if !d.Type().IsRegular() {
		return nil // symlinks and devices are not inputs (safeio refuses them)
	}
	data, err := os.ReadFile(file) //nolint:gosec // G304: a file of the scanned inputs.
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o600) //nolint:gosec // G703: inside our own temp dir.
}

// rootSource reads the scan's files for the patcher.
type rootSource struct{ in *Inputs }

func (s *rootSource) Read(p string) ([]byte, error) {
	if snap, rel, ok := snapshotOf(s.in, p); ok {
		base, err := safeio.ResolveNamed(s.in.Root, snap)
		if err != nil {
			return nil, err
		}
		return safeio.ReadFile(base, rel, s.in.Limits)
	}
	return safeio.ReadFile(s.in.Root, path.Clean(p), s.in.Limits)
}

func (s *rootSource) List(dir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.in.Root, filepath.FromSlash(dir)))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			out = append(out, path.Join(dir, e.Name()))
		}
	}
	return out, nil
}

func (s *rootSource) Walk(dir string) ([]string, error) {
	base := filepath.Join(s.in.Root, filepath.FromSlash(dir))
	var out []string
	err := filepath.WalkDir(base, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			rel, err := filepath.Rel(s.in.Root, file)
			if err != nil {
				return err
			}
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	return out, err
}
