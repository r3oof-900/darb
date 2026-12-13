package app

import (
	"errors"
	"fmt"
	"io"

	"github.com/r3oof-900/darb/internal/config"
	"github.com/r3oof-900/darb/internal/report"
	"github.com/r3oof-900/darb/internal/report/console"
	"github.com/r3oof-900/darb/internal/report/htmlreport"
	"github.com/r3oof-900/darb/internal/report/jsonreport"
	"github.com/r3oof-900/darb/internal/report/junit"
	"github.com/r3oof-900/darb/internal/report/markdown"
	"github.com/r3oof-900/darb/internal/report/sarif"
	"github.com/r3oof-900/darb/internal/rules/catalog"
	"github.com/r3oof-900/darb/pkg/schema"
)

// ErrFormat is returned for an output format that does not exist.
var ErrFormat = errors.New("app: unknown output format")

// Formats are the output formats of "darb scan --format".
func Formats() []string {
	return []string{"console", "json", "sarif", "html", "markdown", "junit"}
}

// Report builds the versioned report document of an analysis.
func Report(a *Analysis, cfg *config.Config, failOn string) *schema.Report {
	in := &report.Input{
		Findings: a.Findings, Registry: a.Registry, CatalogVersion: a.CatalogVersion,
		Gaps: a.Gaps, Collected: a.Collected, GapsOverTolerance: a.GapsCounted, ExitCode: a.ExitCode,
		Graph:             schema.Graph{Nodes: a.Graph.Nodes, Edges: a.Graph.Edges, Pairs: a.Graph.Pairs},
		AssumeCompromised: *cfg.ThreatModel.AssumeCompromised, FailOn: failOn,
	}
	for _, ia := range a.IntendedAccess {
		in.IntendedAccess = append(in.IntendedAccess, schema.IntendedAccess{
			Principal: ia.Principal, Action: ia.Action, Resource: ia.Resource, Status: ia.Status, Detail: ia.Detail,
		})
	}
	for _, n := range a.Notes {
		in.Notes = append(in.Notes, schema.Note{Kind: n.Kind, Subject: n.Subject, Detail: n.Detail})
	}
	r := report.Build(in)
	r.Suppressed, r.ExpiredSuppressions, r.Baseline = a.Suppressed, a.Expired, a.Baseline
	r.Inputs = a.Inputs
	return r
}

// Write renders a report in a format, with the default options.
func Write(w io.Writer, format string, r *schema.Report) error {
	return WriteWith(w, format, r, &WriteOptions{})
}

// WriteLang is Write in a language (html and markdown; "" is en).
func WriteLang(w io.Writer, format, lang string, r *schema.Report) error {
	return WriteWith(w, format, r, &WriteOptions{Lang: lang})
}

// WriteOptions change how a report reads, never what it says: the
// language of html and markdown (--lang), and the console's colour,
// detail and width (--no-color, --verbose, COLUMNS). json, sarif and
// junit ignore them.
type WriteOptions struct {
	Lang    string
	Color   bool
	Verbose bool
	Width   int
}

// RuleTitles returns each rule's title in lang, from the rule catalog; nil for
// English (a report already holds the English titles).
func RuleTitles(lang string) map[string]string {
	if lang != "ar" {
		return nil
	}
	reg, err := catalog.New()
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, r := range reg.Rules() {
		m := r.Meta()
		out[m.ID] = m.In(lang).Title
	}
	return out
}

// Languages are --lang's values.
func Languages() []string { return []string{"en", "ar"} }

// WriteWith renders a report in a format with options.
func WriteWith(w io.Writer, format string, r *schema.Report, o *WriteOptions) error {
	var rep report.Reporter
	switch format {
	case "console":
		rep = console.Reporter{Color: o.Color, Verbose: o.Verbose, Width: o.Width}
	case "json":
		rep = jsonreport.Reporter{}
	case "sarif":
		rep = sarif.Reporter{}
	case "html":
		rep = htmlreport.Reporter{Lang: o.Lang, Titles: RuleTitles(o.Lang)}
	case "markdown":
		rep = markdown.Reporter{Lang: o.Lang, Titles: RuleTitles(o.Lang)}
	case "junit":
		rep = junit.Reporter{}
	default:
		return fmt.Errorf("%w %q (one of %v)", ErrFormat, format, Formats())
	}
	return rep.Write(w, r)
}
