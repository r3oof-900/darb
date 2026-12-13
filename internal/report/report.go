package report

import (
	"io"

	"github.com/r3oof-900/darb/internal/coverage"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/version"
	"github.com/r3oof-900/darb/pkg/schema"
)

// Reporter renders a report document in one format.
type Reporter interface {
	Write(w io.Writer, r *schema.Report) error
}

// Input is everything a report is built from.
type Input struct {
	Findings          []rules.Finding
	Registry          *rules.Registry
	CatalogVersion    string
	IntendedAccess    []schema.IntendedAccess
	Notes             []schema.Note
	Gaps              []coverage.Gap
	Collected         int
	GapsOverTolerance int
	ExitCode          int
	Graph             schema.Graph
	AssumeCompromised bool
	FailOn            string
}

// Build makes the versioned report document.
func Build(in *Input) *schema.Report {
	v := version.Get()
	r := &schema.Report{
		Schema: schema.Version,
		Tool: schema.Tool{
			Name: "darb", Version: v.Version, Commit: v.Commit, RuleCatalog: in.CatalogVersion,
			InformationURI: "https://github.com/r3oof-900/darb",
		},
		ThreatModel:    schema.ThreatModel{AssumeCompromised: in.AssumeCompromised, FailOn: in.FailOn},
		Summary:        schema.Summary{Findings: len(in.Findings), BySeverity: map[string]int{}},
		Findings:       []schema.Finding{},
		IntendedAccess: in.IntendedAccess,
		Coverage:       schema.Coverage{Collected: in.Collected, GapsOverTolerance: in.GapsOverTolerance, Gaps: []schema.Gap{}, Notes: in.Notes},
		Graph:          in.Graph,
		ExitCode:       in.ExitCode,
	}
	if r.IntendedAccess == nil {
		r.IntendedAccess = []schema.IntendedAccess{}
	}
	if r.Coverage.Notes == nil {
		r.Coverage.Notes = []schema.Note{}
	}
	for i := range in.Findings {
		f := finding(&in.Findings[i])
		r.Findings = append(r.Findings, f)
		r.Summary.BySeverity[f.Severity]++
		switch f.Status {
		case rules.StatusConfirmedUnlessDenied:
			r.Summary.ConfirmedUnlessDenied++
		case rules.StatusUnconfirmed:
			r.Summary.Unconfirmed++
		}
	}
	for i := range in.Gaps {
		g := &in.Gaps[i]
		r.Coverage.Gaps = append(r.Coverage.Gaps, schema.Gap{
			Kind: string(g.Kind), Source: g.Source, File: g.File, Line: g.Line, Address: g.Address,
			Account: g.Account, API: g.API, Detail: g.Detail,
		})
	}
	for _, rule := range in.Registry.Rules() {
		m := rule.Meta()
		refs := make([]string, len(m.References))
		for i, ref := range m.References {
			refs[i] = ref.URL
		}
		r.Rules = append(r.Rules, schema.Rule{
			ID: m.ID, Version: m.Version, Kind: m.Kind, Title: m.Title, Rationale: m.Rationale,
			Techniques: nonNil(m.Techniques), References: refs,
		})
	}
	return r
}

func finding(f *rules.Finding) schema.Finding {
	out := schema.Finding{
		Rule: f.Rule, RuleVersion: f.Version, Kind: f.Kind, Title: f.Title,
		Severity: f.Factors.Severity, Score: f.Factors.Score, Confirmed: f.Confirmed, Status: status(f), Undecided: f.Undecided, Confidence: f.Confidence,
		Factors: schema.Factors{
			Exposure: f.Factors.Exposure, Hops: f.Factors.Hops, Preconditions: f.Factors.Preconditions,
			Confidence: f.Factors.Confidence, Likelihood: f.Factors.Likelihood, Classification: f.Factors.Classification,
			BlastRadius: f.Factors.BlastRadius, Impact: f.Factors.Impact,
		},
		Entry: f.Entry, Jewel: f.Jewel, JewelClassification: f.JewelClassification, JewelClassifiedBy: f.JewelClassifiedBy, Resource: f.Resource, Path: f.Path, PathsFound: f.Paths, PathsTruncated: f.Truncated, PathsTruncatedDetail: f.TruncatedDetail,
		Chokepoints: f.Chokepoints, CutCost: f.CutCost, NoFix: f.NoFix, AlternativeFix: f.Alternative, Fix: steps(f.Fix), OtherSideFix: steps(f.OtherSideFix), AlternativeFixDetail: steps(f.AlternativeDetail), AlternativeCost: f.AlternativeCost, SharedFixPossible: f.SharedFix,
		DefaultsUsed: []schema.Default{}, Evidence: f.Evidence, Fingerprint: f.Fingerprint, Location: location(&f.Location), Where: where(f.Where),
		WorstCasePath: f.WorstCasePath, RemediationStatus: f.RemediationStatus,
		Hops: hops(f.Hops), WorstCaseHops: hops(f.WorstCaseHops), Branches: branches(f.Branches),
	}
	if f.Kind == rules.KindPath {
		also, unc := make([]schema.FindingRef, 0, len(f.AlsoFixes)), make([]schema.UncuttableEdge, 0, len(f.Uncuttable))
		for _, r := range f.AlsoFixes {
			also = append(also, schema.FindingRef(r))
		}
		for _, u := range f.Uncuttable {
			unc = append(unc, schema.UncuttableEdge(u))
		}
		out.AlsoFixes, out.Uncuttable, out.CutIncomplete = &also, &unc, f.CutIncomplete
		for _, li := range f.LikelyIntended {
			out.LikelyIntended = append(out.LikelyIntended, schema.LikelyIntended(li))
		}
	}
	for _, key := range f.DefaultsUsed {
		d, _ := model.LookupDefault(key)
		out.DefaultsUsed = append(out.DefaultsUsed, schema.Default{
			Key: key, Setting: d.Setting, Value: d.Value, ValueSource: "default", Reference: d.Reference,
		})
	}
	return out
}

func location(l *model.SourceLocation) *schema.Location {
	if l.IsZero() {
		return nil
	}
	start, end := l.Lines()
	return &schema.Location{File: l.File(), StartLine: start, EndLine: end, Address: l.Address(), ARN: l.ARN(), API: l.API()}
}

func steps(fs []rules.FixStep) []schema.FixStep {
	out := make([]schema.FixStep, len(fs))
	for i := range fs {
		f := &fs[i]
		out[i] = schema.FixStep{Edge: f.Edge, Edges: f.Edges, Side: f.Side, Kind: f.Kind, Policy: f.Policy, Cost: f.Cost, Resolve: f.Resolve}
		for _, r := range f.Requires {
			out[i].Requires = append(out[i].Requires, schema.Requirement{Remove: r.Remove, From: r.From, On: r.On, Unknown: r.Unknown})
		}
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// status: a finding's status; a rule that does not set one is confirmed
// when Confirmed (posture rules), unconfirmed otherwise.
func status(f *rules.Finding) string {
	switch {
	case f.Status != "":
		return f.Status
	case f.Confirmed:
		return rules.StatusConfirmed
	}
	return rules.StatusUnconfirmed
}

func hops(hs []rules.Hop) []schema.Hop {
	if len(hs) == 0 {
		return nil
	}
	out := make([]schema.Hop, len(hs))
	for i, h := range hs {
		out[i] = schema.Hop{Kind: h.Kind, From: h.From, To: h.To, FromKind: h.FromKind, ToKind: h.ToKind, Cut: h.Cut, Parts: hops(h.Parts)}
	}
	return out
}

func branches(bs [][]rules.Hop) [][]schema.Hop {
	if len(bs) == 0 {
		return nil
	}
	out := make([][]schema.Hop, len(bs))
	for i, b := range bs {
		out[i] = hops(b)
	}
	return out
}

func where(w *rules.Where) *schema.Where {
	if w == nil {
		return nil
	}
	out := &schema.Where{
		Resource: w.Resource, PolicyKind: w.PolicyKind, Policy: w.Policy, Console: w.Console, ReadCommand: w.Read, Probe: w.Probe,
		Statements: whereStatements(w.Statements), Start: w.Start,
	}
	if w.Probe != "" {
		out.Change = &schema.WhereChange{Keeps: w.Keeps, Placeholder: w.Placeholder, Verified: w.Verified}
	}
	for i := range w.Exposures {
		x := &w.Exposures[i]
		out.Exposures = append(out.Exposures, schema.WhereExposure{Via: x.Via, Location: location(&x.Location), ReadCommands: x.Read})
	}
	out.Settings, out.RBAC, out.Reach = whereSettings(w.Settings), whereGrants(w.RBAC), w.Reach
	for i := range w.Steps {
		s := &w.Steps[i]
		st := schema.WhereStep{
			Kind: s.Kind, From: s.From, To: s.To, FromKind: s.FromKind, ToKind: s.ToKind, Actions: s.Actions,
			Statements: whereStatements(s.Statements), Location: location(&s.Location), ReadCommands: s.Read,
		}
		if c := s.Cut; c != nil {
			st.Cut = &schema.WhereCut{Side: c.Side, Kind: c.Kind, Policy: c.Policy, Actions: c.Actions, Statements: c.Statements, Users: c.Users}
		}
		out.Steps = append(out.Steps, st)
	}
	return out
}

func whereStatements(ws []rules.WhereStatement) []schema.WhereStatement {
	var out []schema.WhereStatement
	for i := range ws {
		s := &ws[i]
		out = append(out, schema.WhereStatement{
			Index: s.Index, Of: s.Of, Sid: s.Sid, JSON: s.JSON, Highlight: s.Highlight, Missing: s.Missing,
			Location: location(&s.Location), After: s.After, AfterHighlight: s.AfterHighlight, Admits: s.Admits,
			Policy: s.Policy, PolicyKind: s.PolicyKind, Console: s.Console, ReadCommands: s.Read, Default: s.Default,
			Actions: s.Actions, Scope: s.Scope,
		})
		if h := s.HCL; h != nil {
			out[i].HCL = &schema.WhereHCL{Text: h.Text, Location: location(&h.Location), Replace: h.Replace}
		}
	}
	return out
}

func whereSettings(ss []rules.WhereSetting) []schema.WhereSetting {
	var out []schema.WhereSetting
	for i := range ss {
		s := &ss[i]
		out = append(out, schema.WhereSetting{
			Name: s.Name, Value: s.Value, Want: s.Want, Default: s.Default, Location: location(&s.Location), Block: location(&s.Block),
			After: s.After, Lang: s.Lang, Container: s.Container, Created: s.Created, LastUsed: s.LastUsed, Console: s.Console, ReadCommands: s.Read,
		})
	}
	return out
}

func whereGrants(gs []rules.WhereGrant) []schema.WhereGrant {
	var out []schema.WhereGrant
	for i := range gs {
		g := &gs[i]
		out = append(out, schema.WhereGrant{RoleKind: g.RoleKind, RoleName: g.RoleName, Location: location(&g.Location)})
	}
	return out
}
