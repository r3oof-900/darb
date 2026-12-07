// Package export builds the files of a fix that darb serve exports (PR
// 8.6b): plan.md, aws.sh, and the policy documents after (policies/) and
// before (before/) the fix. It only builds them in memory: it writes no
// file and runs nothing (its layer allows neither); the person runs the
// script, after reading it.
//
// Every name enters aws.sh through Quote; each document the fix replaces
// is read from the account first and compared with before/, and the
// script stops if they differ, since the fix is built on data collected
// earlier. A fix that removes a grant (a revoke, or a policy deleted) is
// exported only when the person confirmed it (Input.AllowRevoke).
package export

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Input is one fix of one finding, the data it is built on, and the
// person's confirmation of a revoke.
type Input struct {
	Finding     Finding
	Fix         Fix
	Source      Source
	AllowRevoke bool
}

// Finding is the finding the fix closes.
type Finding struct {
	Rule, Title, Fingerprint, Severity, Entry, Jewel string
}

// Fix is one strategy of the finding's remediation (darb remediate's).
type Fix struct {
	Strategy string
	// VerifiedInMemory is level 1 (darb's model); VerifiedOnFiles level 2
	// (the patched snapshot rescanned). A live scan has no level 2.
	VerifiedInMemory, VerifiedOnFiles bool
	Reasons                           []string
	Changes                           []Change
	// TODO: what darb could not write, to do by hand.
	TODO     []string
	Policies []Policy
}

// Change is one change of the fix: the edge it breaks and how.
type Change struct {
	Edge, Side, Kind, Why string
}

// Policy is an inline policy of a role, user or group that the fix
// replaces (After) or deletes (After empty).
type Policy struct {
	OwnerKind, OwnerName, Account, Name string
	Before, After                       string
}

// Source is the data the fix is built on.
type Source struct {
	// Live: a live scan (the fix is verified in darb's model only); else
	// a snapshot.
	Live bool
	// Label says what was scanned: the snapshot's path, or the live
	// scan's profile and regions.
	Label string
	// Collected is when the data was collected; CollectedNote says how
	// that is known.
	Collected     time.Time
	CollectedNote string
	// Profile and Region are the names the script starts with (empty:
	// the person sets them). Names only: never a credential.
	Profile, Region string
}

// File is one file of an export: its path in the export's folder
// (slash-separated, local) and its content.
type File struct {
	Path string
	Data []byte
}

var (
	// ErrRevoke is returned when the fix removes a grant written on purpose
	// (a revoke, or a policy deleted) and the person has not confirmed it.
	ErrRevoke = errors.New("export: the fix removes a grant: confirm the revoke to export it")
	// ErrNothing is returned when the fix holds nothing to export.
	ErrNothing = errors.New("export: the fix changes nothing")
)

// OwnerKinds are the owners of the inline policies an export scripts
// (Step.Kind).
var OwnerKinds = []string{"role", "user", "group"}

var ownerKinds = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range OwnerKinds {
		m[k] = true
	}
	return m
}()

// Build makes the export's files. A fix that is not verified (level 1,
// and level 2 unless the scan is live) or that holds a TODO gets plan.md
// only: what to do by hand, no command.
func Build(in *Input) ([]File, error) {
	f := &in.Fix
	if len(f.Changes) == 0 && len(f.Policies) == 0 && len(f.TODO) == 0 {
		return nil, ErrNothing
	}
	if revokes(f) && !in.AllowRevoke {
		return nil, ErrRevoke
	}
	steps := make([]step, 0, len(f.Policies))
	for i := range f.Policies {
		s, err := newStep(i, &f.Policies[i])
		if err != nil {
			return nil, err
		}
		steps = append(steps, s)
	}
	scripted := verified(in) && len(f.TODO) == 0 && len(steps) > 0
	files := []File{{Path: "plan.md", Data: []byte(plan(in, steps, scripted, wordsOf(manual(in, steps, scripted))))}}
	if !scripted {
		return files, nil
	}
	script, err := awsScript(in, steps)
	if err != nil {
		return nil, err
	}
	files = append(files, File{Path: "aws.sh", Data: []byte(script)})
	for _, s := range steps {
		files = append(files, File{Path: s.before, Data: []byte(s.p.Before + "\n")})
		if s.p.After != "" {
			files = append(files, File{Path: s.after, Data: []byte(s.p.After + "\n")})
		}
	}
	return files, nil
}

// Outline is what an export holds, for its preview: the steps aws.sh
// runs (Commands, in order) and those left to do by hand (Manual, in
// plan.md's order), and whether the fix removes a grant.
type Outline struct {
	Scripted bool
	Commands []Step
	Manual   []Step
	Revokes  bool
}

// Step is a step of an export as a code and its values, for a page to
// word in its language; plan.md and aws.sh word it in English (Words).
type Step struct {
	// Code: StepReplace, StepDelete (a policy, by Kind, Principal, Policy
	// and Account), or StepTodo (Text, the engine's own words).
	Code                             string
	Kind, Principal, Policy, Account string
	// Why a policy's step has no command (a manual step): WhyNotInModel,
	// WhyNotOnSnapshot or WhyNotWritten; empty for a command.
	Why  string
	Text string
}

// The codes of a Step.
const (
	StepReplace = "replace_inline_policy"
	StepDelete  = "delete_inline_policy"
	StepTodo    = "todo"
)

// Why a policy's step has no command (Step.Why).
const (
	WhyNotInModel    = "not_verified_in_model"
	WhyNotOnSnapshot = "not_verified_on_snapshot"
	WhyNotWritten    = "steps_not_written"
)

var whyWords = map[string]string{
	WhyNotInModel:    "darb did not verify this fix in its model",
	WhyNotOnSnapshot: "darb did not verify this fix on the patched snapshot",
	WhyNotWritten:    "the fix holds steps darb could not write",
}

// Words is the step in English, as plan.md and aws.sh say it (names
// quoted).
func (s *Step) Words() string {
	if s.Code == StepTodo {
		return s.Text
	}
	what := "replace"
	if s.Code == StepDelete {
		what = "delete"
	}
	w := fmt.Sprintf("%s the inline policy %s of %s %s (account %s)", what, Quote(s.Policy), s.Kind, Quote(s.Principal), Quote(s.Account))
	if s.Why != "" {
		w += ": no command written, " + whyWords[s.Why]
	}
	return w
}

func wordsOf(steps []Step) []string {
	out := make([]string, 0, len(steps))
	for i := range steps {
		out = append(out, steps[i].Words())
	}
	return out
}

// stepOf: a policy step as an outline's Step (a command: no Why).
func stepOf(s step) Step {
	code := StepReplace
	if s.p.After == "" {
		code = StepDelete
	}
	return Step{Code: code, Kind: s.p.OwnerKind, Principal: s.p.OwnerName, Policy: s.p.Name, Account: s.p.Account}
}

// Describe outlines the export of in (the errors of Build, ErrRevoke
// aside: an outline says the fix revokes instead).
func Describe(in *Input) (*Outline, error) {
	f := &in.Fix
	if len(f.Changes) == 0 && len(f.Policies) == 0 && len(f.TODO) == 0 {
		return nil, ErrNothing
	}
	steps := make([]step, 0, len(f.Policies))
	for i := range f.Policies {
		s, err := newStep(i, &f.Policies[i])
		if err != nil {
			return nil, err
		}
		steps = append(steps, s)
	}
	o := &Outline{Revokes: revokes(f)}
	o.Scripted = verified(in) && len(f.TODO) == 0 && len(steps) > 0
	if o.Scripted {
		for _, s := range steps {
			o.Commands = append(o.Commands, stepOf(s))
		}
	}
	o.Manual = manual(in, steps, o.Scripted)
	return o, nil
}

// manual: what is left to do by hand: each TODO, and each policy change
// when there is no script, with why there is none.
func manual(in *Input, steps []step, scripted bool) []Step {
	out := make([]Step, 0, len(in.Fix.TODO)+len(steps))
	for _, t := range in.Fix.TODO {
		out = append(out, Step{Code: StepTodo, Text: t})
	}
	if scripted {
		return out
	}
	why := WhyNotWritten
	switch {
	case !in.Fix.VerifiedInMemory:
		why = WhyNotInModel
	case !in.Fix.VerifiedOnFiles && !in.Source.Live:
		why = WhyNotOnSnapshot
	}
	for _, s := range steps {
		st := stepOf(s)
		st.Why = why
		out = append(out, st)
	}
	return out
}

// verified: level 1, and level 2 unless the scan is live (it has none).
func verified(in *Input) bool {
	return in.Fix.VerifiedInMemory && (in.Fix.VerifiedOnFiles || in.Source.Live)
}

// revokes: the fix removes a grant written on purpose.
func revokes(f *Fix) bool {
	for _, c := range f.Changes {
		if c.Kind != "narrow" && c.Kind != "resolve" {
			return true
		}
	}
	for i := range f.Policies {
		if f.Policies[i].After == "" {
			return true
		}
	}
	return false
}

// step is one policy the script replaces or deletes, with its files.
type step struct {
	n             int
	p             *Policy
	before, after string
}

func newStep(i int, p *Policy) (step, error) {
	if !ownerKinds[p.OwnerKind] || p.OwnerName == "" || p.Name == "" {
		return step{}, fmt.Errorf("export: policy %d: not an inline policy of a role, user or group", i+1)
	}
	for _, d := range []string{p.Before, p.After} {
		if d != "" && !isObject(d) {
			return step{}, fmt.Errorf("export: policy %q of %s %q: a document is not a JSON object", p.Name, p.OwnerKind, p.OwnerName)
		}
	}
	if p.Before == "" {
		return step{}, fmt.Errorf("export: policy %q of %s %q: no document to check the account against", p.Name, p.OwnerKind, p.OwnerName)
	}
	name := fmt.Sprintf("%02d-%s-%s-%s.json", i+1, p.OwnerKind, slug(p.OwnerName), slug(p.Name))
	return step{n: i + 1, p: p, before: "before/" + name, after: "policies/" + name}, nil
}

func isObject(s string) bool {
	var v map[string]any
	return json.Unmarshal([]byte(s), &v) == nil
}
