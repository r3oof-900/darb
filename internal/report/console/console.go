// Package console writes the report for a terminal: a header, the counts
// by severity, a table of the findings, each finding with its path as a
// tree and its fix, the coverage gaps, and the exit code with its reason.
// It never says "secure": an empty result states the coverage it rests
// on. The same report always gives the same text (no clock, no
// randomness; colour only when asked).
package console

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/r3oof-900/darb/pkg/schema"
)

// Reporter writes plain text.
type Reporter struct {
	// Color: ANSI colours (a terminal, not NO_COLOR, not --no-color).
	Color bool
	// Verbose: every finding's full evidence (--verbose).
	Verbose bool
	// Width: the terminal's columns (COLUMNS); 0 is 100.
	Width int
}

type printer struct {
	w       io.Writer
	err     error
	color   bool
	verbose bool
	width   int
}

// ANSI styles.
const (
	bold   = "\x1b[1m"
	red    = "\x1b[31m"
	yellow = "\x1b[33m"
	cyan   = "\x1b[36m"
	dim    = "\x1b[2m"
	reset  = "\x1b[0m"
)

// paint: s in style, when colour is on.
func (p *printer) paint(style, s string) string {
	if !p.color || s == "" {
		return s
	}
	return style + s + reset
}

// sevStyle: a severity's colour.
func sevStyle(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return bold + red
	case "high":
		return red
	case "medium":
		return yellow
	case "low":
		return cyan
	}
	return dim
}

// colored writes a table, its severity words in their colours (after
// tabwriter has aligned it: the escapes take no column).
func (p *printer) colored(table string) {
	if !p.color {
		p.printf("%s", table)
		return
	}
	for _, line := range strings.SplitAfter(table, "\n") {
		for _, sev := range severities {
			for _, word := range []string{strings.ToUpper(sev), sev} {
				if i := strings.Index(line, word+" "); i >= 0 && (i == 0 || line[i-1] == ' ') {
					line = line[:i] + p.paint(sevStyle(sev), word) + line[i+len(word):]
					goto done
				}
			}
		}
	done:
		p.printf("%s", line)
	}
}

func (p *printer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

// severities in report order.
var severities = []string{"critical", "high", "medium", "low", "info"}

// Write renders r.
func (rep Reporter) Write(w io.Writer, r *schema.Report) error {
	p := &printer{w: w, color: rep.Color, verbose: rep.Verbose, width: rep.Width}
	if p.width <= 0 {
		p.width = 100
	}
	p.header(r)
	if r.Coverage.Collected == 0 {
		p.printf("%s\n\n", p.paint(red+bold, "NOTHING WAS SCANNED: no input produced data. This is not a clean result."))
	}
	p.warnings(r.Coverage.Notes)
	p.triage(r)
	p.counts(r)
	if e := r.ExecutiveSummary; e != nil {
		p.explanation("", e)
		p.printf("\n")
	}
	if len(r.Findings) > 0 {
		p.table(r.Findings)
		for i := range r.Findings {
			p.finding(i+1, &r.Findings[i])
		}
	}
	for _, ia := range r.IntendedAccess {
		p.printf("intended access %s %s %s: %s %s\n", ia.Principal, ia.Action, ia.Resource, ia.Status, ia.Detail)
	}
	if len(r.Findings) == 0 && r.Coverage.Collected > 0 {
		p.printf("No findings at or above any threshold in what was scanned.\n\n")
	}
	p.gaps(r.Coverage.Gaps)
	p.printf("%s\n", p.paint(bold, exitLine(r)))
	return p.err
}

// header: what was scanned, by which darb, under which threat model.
func (p *printer) header(r *schema.Report) {
	p.printf("%s %s · rule catalog %s", p.paint(bold, "darb"), r.Tool.Version, r.Tool.RuleCatalog)
	if r.GeneratedAt != "" {
		p.printf(" · %s", r.GeneratedAt)
	}
	p.printf("\n")
	if src := sources(r.Inputs); src != "" {
		p.printf("source: %s\n", p.cut(src, p.width-len("source: ")))
	}
	p.printf("threat model: assume compromised = %t · fail on %s\n", r.ThreatModel.AssumeCompromised, r.ThreatModel.FailOn)
	p.printf("coverage: %d inputs collected · %d gaps beyond tolerance · graph %d nodes, %d edges\n\n",
		r.Coverage.Collected, r.Coverage.GapsOverTolerance, r.Graph.Nodes, r.Graph.Edges)
}

// sources: the inputs in a few words (kind and path, cluster or accounts).
func sources(in []schema.ScannedInput) string {
	parts := make([]string, 0, len(in))
	for _, i := range in {
		s := i.Kind
		switch {
		case i.Path != "":
			s += " " + i.Path
		case i.Cluster != "":
			s += " " + i.Cluster
		case len(i.Accounts) > 0:
			s += " " + strings.Join(i.Accounts, ",")
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}

// counts: the findings by severity, as a table.
func (p *printer) counts(r *schema.Report) {
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SEVERITY\tFINDINGS")
	for _, sev := range severities {
		_, _ = fmt.Fprintf(tw, "%s\t%d\n", sev, r.Summary.BySeverity[sev])
	}
	_ = tw.Flush()
	p.colored(b.String())
	p.printf("confirmed unless denied %d · unconfirmed %d (severities are the worst case of every unknown)\n\n", r.Summary.ConfirmedUnlessDenied, r.Summary.Unconfirmed)
}

// table: one line per finding: #, severity, score, rule, from → to (cut
// to the terminal's width with "…"), fix cost.
func (p *printer) table(fs []schema.Finding) {
	type row struct{ n, sev, score, rule, route, cost string }
	rows := make([]row, 0, len(fs))
	fixed := len("#") + len("SEVERITY") + len("SCORE") + len("FIX COST") + 5*2
	ruleW := len("RULE")
	for i := range fs {
		f := &fs[i]
		cost := "—"
		switch {
		case f.NoFix:
			cost = "no fix"
		case f.Kind == "path" && len(f.Fix) > 0:
			cost = fmt.Sprint(f.CutCost)
		}
		route := f.Resource
		if route == "" {
			route = short(f.Entry) + " → " + short(f.Jewel)
		}
		rows = append(rows, row{fmt.Sprint(i + 1), strings.ToUpper(f.Severity), fmt.Sprint(f.Score), f.Rule, route, cost})
		ruleW = max(ruleW, len(f.Rule))
		fixed = max(fixed, len(fmt.Sprint(i+1))+len("SEVERITY")+len("SCORE")+len("FIX COST")+5*2)
	}
	routeW := max(12, p.width-fixed-ruleW)
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "#\tSEVERITY\tSCORE\tRULE\tFROM → TO\tFIX COST")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.n, r.sev, r.score, r.rule, p.cut(r.route, routeW), r.cost)
	}
	_ = tw.Flush()
	p.printf("%s\n", p.paint(bold, "FINDINGS"))
	p.colored(b.String())
	p.printf("\n")
}

// gaps: the coverage gaps as a table (the first 20 unless --verbose).
func (p *printer) gaps(gs []schema.Gap) {
	if len(gs) == 0 {
		return
	}
	limit := len(gs)
	if !p.verbose {
		limit = min(limit, 20)
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KIND\tSOURCE\tWHERE\tDETAIL")
	for i := range gs[:limit] {
		g := &gs[i]
		where := g.Address
		if g.File != "" {
			where = fmt.Sprintf("%s:%d", g.File, g.Line)
		} else if g.API != "" {
			where = strings.TrimSpace(g.Account + " " + g.API + " " + g.Address)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", g.Kind, g.Source, p.cut(where, 40), p.cut(oneLine(g.Detail), max(20, p.width-70)))
	}
	_ = tw.Flush()
	p.printf("%s (%d)\n", p.paint(bold, "COVERAGE GAPS"), len(gs))
	p.printf("%s", b.String())
	if limit < len(gs) {
		p.printf("… %d more (--verbose lists them all; the JSON report has every one)\n", len(gs)-limit)
	}
	p.printf("\n")
}

// exitLine: the exit code and why.
func exitLine(r *schema.Report) string {
	// severities runs from critical down: count until the threshold,
	// inclusive (the loop used to count from the threshold down, which
	// matched only while no finding was below it but low).
	at := 0
	for _, sev := range severities {
		at += r.Summary.BySeverity[sev]
		if sev == r.ThreatModel.FailOn {
			break
		}
	}
	switch r.ExitCode {
	case 0:
		return fmt.Sprintf("exit code 0: no finding at or above %s", r.ThreatModel.FailOn)
	case 1:
		return fmt.Sprintf("exit code 1: %d finding(s) at or above %s", at, r.ThreatModel.FailOn)
	case 3:
		return fmt.Sprintf("exit code 3: the scan is incomplete (%d gaps beyond tolerance, %d inputs collected)", r.Coverage.GapsOverTolerance, r.Coverage.Collected)
	}
	return fmt.Sprintf("exit code %d", r.ExitCode)
}

// short: the last part of a name (an ARN's resource, a path's base).
func short(id string) string {
	if i := strings.LastIndexAny(id, "/:"); i >= 0 && i < len(id)-1 {
		return id[i+1:]
	}
	return id
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// cut: s in at most n characters, "…" in place of the rest.
func (p *printer) cut(s string, n int) string {
	if n < 2 || utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// warnings prints the notes a reader must see before trusting the result:
// unknown grants (managed policies missing from the snapshot), incomplete
// or unknown service coverage, TLS verification off; and, as notes, the
// pairs whose path listing stopped at a cap (item 36).
func (p *printer) warnings(notes []schema.Note) {
	n := 0
	for _, note := range notes {
		switch note.Kind {
		case schema.NoteManagedPolicies, schema.NoteInsecureTLS, schema.NoteUnclassified, schema.NoteIntendedOtherRoute:
			p.printf("WARNING: %s\n", note.Detail)
		case schema.NoteServiceCoverage:
			p.printf("WARNING: coverage of %s: %s\n", note.Subject, note.Detail)
		case schema.NotePathsTruncated:
			p.printf("note: paths of %s: %s\n", note.Subject, note.Detail) // item 36: a note, not a gap
		default:
			continue
		}
		n++
	}
	if n > 0 {
		p.printf("\n")
	}
}

// triage prints the suppressions and the baseline comparison: an expired
// suppression is a warning (its finding fires again).
func (p *printer) triage(r *schema.Report) {
	for _, e := range r.ExpiredSuppressions {
		fires := "its finding is no longer present"
		if e.Fires {
			fires = "its finding fires again"
		}
		p.printf("WARNING: the suppression of %s (owner %s) expired on %s: %s\n", e.Fingerprint, e.Owner, e.Expires, fires)
	}
	if len(r.Suppressed) > 0 {
		p.printf("suppressed %d finding(s) (.darb-ignore.yaml; listed in the JSON report)\n", len(r.Suppressed))
	}
	if b := r.Baseline; b != nil {
		p.printf("baseline %s: %d new, %d unchanged (not shown), %d resolved\n", b.File, b.New, b.Unchanged, len(b.Resolved))
		for _, res := range b.Resolved {
			p.printf("  resolved %s %s%s%s\n", res.Rule, res.Entry, arrow(res.Jewel), res.Resource)
		}
	}
	if len(r.ExpiredSuppressions) > 0 || len(r.Suppressed) > 0 || r.Baseline != nil {
		p.printf("\n")
	}
}

func arrow(jewel string) string {
	if jewel == "" {
		return ""
	}
	return " -> " + jewel
}
