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

var ownerKinds = map[string]bool{"role": true, "user": true, "group": true}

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
	files := []File{{Path: "plan.md", Data: []byte(plan(in, steps, scripted, manual(in, steps, scripted)))}}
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
// runs (Commands, in order) and those left to do by hand (Manual, as
// plan.md lists them), and whether the fix removes a grant.
type Outline struct {
	Scripted bool
	Commands []string
	Manual   []string
	Revokes  bool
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
			o.Commands = append(o.Commands, describe(s))
		}
	}
	o.Manual = manual(in, steps, o.Scripted)
	return o, nil
}

// manual: what is left to do by hand: each TODO, and each policy change
// when there is no script, with why there is none.
func manual(in *Input, steps []step, scripted bool) []string {
	out := append([]string{}, in.Fix.TODO...)
	if scripted {
		return out
	}
	why := "the fix holds steps darb could not write"
	switch {
	case !in.Fix.VerifiedInMemory:
		why = "darb did not verify this fix in its model"
	case !in.Fix.VerifiedOnFiles && !in.Source.Live:
		why = "darb did not verify this fix on the patched snapshot"
	}
	for _, s := range steps {
		out = append(out, describe(s)+": no command written, "+why)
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
