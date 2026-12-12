package console

import (
	"strconv"
	"strings"

	"github.com/r3oof-900/darb/pkg/schema"
)

// finding prints finding n: its heading, its path as a tree (or its
// resource and evidence), its fix and alternative on lines of their own,
// what it relies on, and its fingerprint.
func (p *printer) finding(n int, f *schema.Finding) {
	confirmed := ""
	switch f.Status {
	case "confirmed_unless_denied":
		confirmed = " CONFIRMED UNLESS DENIED (confidence " + f.Confidence + ")"
	case "unconfirmed":
		confirmed = " UNCONFIRMED (confidence " + f.Confidence + ")"
	}
	// "[SEVERITY SCORE] RULE" stays as it was: scripts look for it.
	p.printf("%s %s%s %s  %s\n", p.paint(dim, "#"+itoa(n)), p.paint(sevStyle(f.Severity), "["+strings.ToUpper(f.Severity)+" "+itoa(f.Score)+"]"), confirmed, f.Rule, p.paint(bold, f.Title))
	if f.Resource != "" {
		p.resource(f)
	} else {
		p.path(f)
	}
	if e := f.Explanation; e != nil {
		p.explanation("    ", e)
	}
	if len(f.Chokepoints) > 0 {
		p.printf("    %s (cost %d): %s\n", p.paint(bold, "fix"), f.CutCost, strings.Join(f.Chokepoints, "; "))
	}
	if f.NoFix {
		p.printf("    no fix within the configured constraints\n")
	}
	p.fixes(f)
	if f.RemediationStatus == "partial_pending_resolution" {
		p.printf("    resolve the unknowns listed, then rescan: the fix may need more steps once they are known\n")
	}
	p.likely(f)
	for _, r := range f.SharedFixPossible {
		p.printf("    shared fix possible: one change to the policy of %s breaks several cut edges\n", r)
	}
	if len(f.AlternativeFixDetail) == 0 {
		for _, alt := range f.AlternativeFix {
			p.printf("    %s: %s\n", p.paint(bold, "alternative"), alt)
		}
	}
	for i := range f.AlternativeFixDetail {
		s := &f.AlternativeFixDetail[i]
		p.printf("    %s: %s\n", p.paint(bold, "alternative"), s.Edge)
		p.step("      ", s)
	}
	for _, d := range f.DefaultsUsed {
		p.printf("    relies on a default: %s = %s (%s)\n", d.Setting, d.Value, d.Reference)
	}
	if f.Location != nil && f.Location.File != "" {
		p.printf("    at %s:%d\n", f.Location.File, f.Location.StartLine)
	}
	p.printf("    %s\n\n", p.paint(dim, "fingerprint "+f.Fingerprint))
}

func itoa(n int) string { return strconv.Itoa(n) }

// fixes prints the chosen side of each cut edge and the other sides.
func (p *printer) fixes(f *schema.Finding) {
	for i := range f.Fix {
		p.step("      ", &f.Fix[i])
	}
	for i := range f.OtherSideFix {
		p.step("      or the ", &f.OtherSideFix[i])
	}
}

// step prints one fix: its side and kind, the policy to change and its cost;
// a revoke removes an explicit grant, so it carries a warning (SCORING.md §4.1).
func (p *printer) step(prefix string, s *schema.FixStep) {
	if s.Kind == "resolve" {
		p.printf("%s%s side, resolve: %s is unknown: %s (no change)\n", prefix, s.Side, s.Policy, s.Resolve)
		return
	}
	indent := strings.Repeat(" ", len(prefix))
	if s.Side == "credential" {
		// Access keys (item 21): a manual step; the policy is the CLI to run.
		p.printf("%scredential side, deactivate the access keys (cost %d): %s\n", prefix, s.Cost, s.Policy)
		p.printf("%s  deactivating a key stops whatever uses it; check its last use first\n", indent)
		return
	}
	if key, grant, ok := strings.Cut(s.Policy, "#grant/"); ok && !strings.Contains(grant, ", ") {
		// A KMS grant (model.GrantDocMarker): it is revoked, not changed.
		p.printf("%s%s side, %s: revoke the KMS grant %s on %s (cost %d)\n", prefix, s.Side, s.Kind, grant, key, s.Cost)
	} else {
		p.printf("%s%s side, %s: change %s (cost %d)\n", prefix, s.Side, s.Kind, s.Policy, s.Cost)
	}
	if len(s.Edges) > 1 { // item 43: one change, several edges of this finding
		p.printf("%s  one change, breaks: %s\n", indent, strings.Join(s.Edges, "; "))
	}
	if s.Kind == "revoke" {
		p.printf("%s  this removes an explicit grant; confirm it is not needed\n", indent)
	}
	for _, r := range s.Requires { // item 41: this side holds only with the rewrite removed
		p.printf("%s  %s\n", indent, r.Text())
	}
}

// resource prints a posture finding's resource and the evidence: which
// statement or setting it is (a broad grant names its statement).
func (p *printer) resource(f *schema.Finding) {
	p.printf("    resource: %s\n", f.Resource)
	shown := f.Evidence
	if !p.verbose && len(shown) > maxEvidence {
		shown = shown[:maxEvidence]
	}
	for _, ev := range shown {
		p.printf("    evidence: %s\n", ev)
	}
	if n := len(f.Evidence) - len(shown); n > 0 {
		p.printf("    … %d more evidence lines (--verbose shows them; the JSON report has every one)\n", n)
	}
}

// maxEvidence: the evidence lines of a finding shown without --verbose.
const maxEvidence = 3

// path prints a path finding's entry and jewel, what would decide it when
// it is unconfirmed, and its steps.
func (p *printer) path(f *schema.Finding) {
	p.printf("    %s -> %s\n", f.Entry, f.Jewel)
	if f.JewelClassification == "unclassified" {
		p.printf("    the jewel has no classification (unclassified): tag it or list it in crown_jewels.explicit\n")
	} else if f.JewelClassification != "" {
		p.printf("    the jewel is %s (classified by %s)\n", f.JewelClassification, f.JewelClassifiedBy)
	}
	for _, u := range f.Undecided {
		p.printf("    undecided: %s\n", u)
	}
	for i, step := range f.Path {
		branch := "\u251c\u2500 " // the path as a tree: each step on its own branch
		if i == len(f.Path)-1 {
			branch = "\u2514\u2500 "
		}
		p.printf("    %s%s\n", branch, step)
	}
}

// explanation prints an explanation under its label (DESIGN.md §10).
func (p *printer) explanation(indent string, e *schema.Explanation) {
	p.printf("%s%s:\n", indent, e.Label())
	for _, part := range []struct{ name, text string }{{"", e.Summary}, {"the attack: ", e.Attack}, {"the fix: ", e.Fix}} {
		if part.text != "" {
			p.printf("%s  %s%s\n", indent, part.name, strings.ReplaceAll(part.text, "\n", "\n"+indent+"  "))
		}
	}
}

// likely prints a cut that leaves a path (a darb bug, item 32), a
// truncated path listing (item 18), and each likely-intended pair (item 9)
// with the declaration that would confirm it.
func (p *printer) likely(f *schema.Finding) {
	if f.CutIncomplete {
		p.printf("    WARNING: the fix above leaves a path from the entry to the jewel (a darb bug): do not trust it\n")
	}
	if f.PathsTruncatedDetail != "" {
		p.printf("    paths: %s\n", f.PathsTruncatedDetail)
	}
	for _, li := range f.LikelyIntended {
		if li.Cut {
			// No cheaper cut was left (review of #17): the fix takes it.
			p.printf("    likely intended: %s reads %s (%s). The fix above cuts it: "+
				"this removes access that the bucket policy grants explicitly; declare intended_access if it is needed:\n",
				li.Principal, li.Resource, li.Evidence)
		} else {
			p.printf("    likely intended: %s reads %s (%s); not cut. Confirm it in darb.yaml:\n", li.Principal, li.Resource, li.Evidence)
		}
		for _, w := range li.Declare {
			p.printf("      intended_access: - {principal: %q, action: \"s3:GetObject\", resource: \"%s/*\"}\n", w, li.Resource)
		}
		if len(li.Declare) == 0 {
			p.printf("      (no workload has it as its own role: intended_access names workloads; cut the route into it instead)\n")
		}
	}
}
