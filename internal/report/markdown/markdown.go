package markdown

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/report"
	"github.com/r3oof-900/darb/pkg/schema"
)

// MaxBytes bounds the comment: GitHub refuses a pull request comment over
// 65536 characters; this leaves room for a wrapper around it.
const MaxBytes = 60000

// Reporter writes a summary for a pull request comment: the counts, the
// attack paths by severity with their recommended fix, the
// misconfigurations, and the coverage. Every name from the input is a code
// span, so it cannot become a link, a mention or markup.
type Reporter struct {
	// Limit overrides MaxBytes (tests).
	Limit int
	// Lang is en (the default, "") or ar.
	Lang string
	// Titles: each rule's title in Lang, from the rule catalog (nil: the
	// report's own titles).
	Titles map[string]string
}

var severities = []string{"critical", "high", "medium", "low", "info"}

func rank(s string) int {
	if i := slices.Index(severities, s); i >= 0 {
		return i
	}
	return len(severities)
}

// code is an inline code span holding s literally: line breaks become
// spaces, table pipes are escaped (GitHub splits cells on them even in
// code), and the fence is longer than any backtick run in s.
func code(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ", "|", `\|`).Replace(s)
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || longest > 0 {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

// Write renders r: a summary table, the findings, fixes and gaps as
// tables, then each finding in detail and the coverage, within the limit.
// Account IDs are masked (report.MaskAccountIDs): a comment people share.
func (rep Reporter) Write(w io.Writer, r *schema.Report) error {
	r, err := report.MaskedAccounts(r)
	if err != nil {
		return err
	}
	limit := rep.Limit
	if limit == 0 {
		limit = MaxBytes
	}
	l := words[rep.Lang]
	if l == nil {
		rep.Lang, l = "en", words["en"]
	}
	var head, tail strings.Builder
	open, end := "", ""
	if rep.Lang == "ar" {
		open, end = "<div dir=\"rtl\">\n\n", "\n</div>\n"
	}
	header(&head, r, rep.Lang)
	fs := slices.Clone(r.Findings)
	for i := range fs {
		if t := rep.Titles[fs[i].Rule]; t != "" {
			fs[i].Title = t
		}
	}
	slices.SortStableFunc(fs, func(a, b schema.Finding) int {
		if d := rank(a.Severity) - rank(b.Severity); d != 0 {
			return d
		}
		return b.Score - a.Score
	})
	// The tables first (findings, fixes, gaps), then the details (10.3).
	var tables strings.Builder
	fixTable(&tables, fs, rep.Lang)
	gapTable(&tables, r.Coverage.Gaps, l)
	coverage(&tail, r, rep.Lang)
	budget := limit - len(open) - len(end) - head.Len() - tables.Len() - tail.Len() - 200
	table := findingTable(fs, rep.Lang, budget/2)
	body := findings(fs, budget-len(table), rep.Lang)
	_, err = io.WriteString(w, open+head.String()+table+tables.String()+body+tail.String()+end)
	return err
}

func header(b *strings.Builder, r *schema.Report, lang string) {
	l := words[lang]
	fmt.Fprintf(b, l["title"]+"\n\n", r.Summary.Findings)
	b.WriteString(l["summary"] + "\n\n| " + l["severity"] + " | " + l["findings"] + " |\n|---|---|\n")
	for _, s := range severities {
		fmt.Fprintf(b, "| %s | %d |\n", sevWords[lang][s], r.Summary.BySeverity[s])
	}
	fmt.Fprintf(b, "\n"+l["exit"]+"\n\n", r.ExitCode, r.ThreatModel.FailOn, r.Summary.ConfirmedUnlessDenied, r.Summary.Unconfirmed)
	if r.Coverage.Collected == 0 {
		b.WriteString(l["nothing"] + "\n\n")
	}
	if e := r.ExecutiveSummary; e != nil {
		fmt.Fprintf(b, "> %s: %s\n\n", report.ExplanationLabel(lang, e), code(e.Summary))
	}
}

// short: the last part of a name (an ARN's resource, a path's base).
func short(id string) string {
	if i := strings.LastIndexAny(id, "/:"); i >= 0 && i < len(id)-1 {
		return id[i+1:]
	}
	return id
}

// findingTable: one row per finding, within budget bytes.
func findingTable(fs []schema.Finding, lang string, budget int) string {
	l := words[lang]
	if len(fs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(l["table"] + "\n\n| " + strings.Join([]string{l["n"], l["severity"], l["score"], l["rule"], l["route"], l["cost"]}, " | ") + " |\n|---|---|---|---|---|---|\n")
	for i := range fs {
		f := &fs[i]
		route := code(short(f.Resource))
		if f.Resource == "" {
			route = arrow(lang, code(short(f.Entry))+" → "+code(short(f.Jewel)))
		}
		cost := "—"
		switch {
		case f.NoFix:
			cost = l["noFix"]
		case len(f.Fix) > 0:
			cost = fmt.Sprint(f.CutCost)
		}
		row := fmt.Sprintf("| %d | %s | %d | %s | %s | %s |\n", i+1, sevWords[lang][f.Severity], f.Score, f.Rule, route, cost)
		if b.Len()+len(row) > budget-80 {
			fmt.Fprintf(&b, "\n"+l["moreRows"]+"\n", len(fs)-i)
			break
		}
		b.WriteString(row)
	}
	return b.String() + "\n"
}

// fixTable: the first changes that close the most paths (each path's
// first fix step; alike when they change the same policy the same way).
func fixTable(b *strings.Builder, fs []schema.Finding, lang string) {
	l := words[lang]
	type row struct {
		step  *schema.FixStep
		paths int
	}
	var rows []row
	at := map[string]int{}
	for i := range fs {
		if len(fs[i].Fix) == 0 {
			continue
		}
		s := &fs[i].Fix[0]
		key := s.Edge + "|" + s.Kind + "|" + s.Policy
		if j, ok := at[key]; ok {
			rows[j].paths++
			continue
		}
		at[key] = len(rows)
		rows = append(rows, row{s, 1})
	}
	if len(rows) == 0 {
		return
	}
	slices.SortStableFunc(rows, func(a, b row) int { return b.paths - a.paths })
	b.WriteString(l["fixes"] + "\n\n| " + l["change"] + " | " + l["closes"] + " | " + l["cost"] + " |\n|---|---|---|\n")
	for _, r := range rows[:min(10, len(rows))] {
		fmt.Fprintf(b, "| %s %s | %d | %d |\n", report.Word(lang, "verb", r.step.Kind), code(r.step.Policy), r.paths, r.step.Cost)
	}
	b.WriteString("\n")
}

// gapTable: the first 20 coverage gaps.
func gapTable(b *strings.Builder, gs []schema.Gap, l map[string]string) {
	if len(gs) == 0 {
		return
	}
	b.WriteString(l["gaps"] + "\n\n| " + l["kind"] + " | " + l["source"] + " | " + l["where"] + " | " + l["detail"] + " |\n|---|---|---|---|\n")
	for i := range gs[:min(20, len(gs))] {
		g := &gs[i]
		where := strings.TrimSpace(strings.Join([]string{g.File, g.Address, g.Account, g.API}, " "))
		if g.Line > 0 {
			where = fmt.Sprintf("%s:%d %s", g.File, g.Line, strings.TrimSpace(g.Address))
		}
		detail := g.Detail
		if len(detail) > 160 {
			detail = detail[:160] + "…"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n", g.Kind, code(g.Source), code(where), code(detail))
	}
	if len(gs) > 20 {
		fmt.Fprintf(b, "\n"+l["moreGaps"]+"\n", len(gs)-20)
	}
	b.WriteString("\n")
}

func pathBlock(f *schema.Finding, lang string) string {
	var b strings.Builder
	status := ""
	if f.Status != "confirmed" {
		status = " · " + strings.ReplaceAll(f.Status, "_", " ")
		if lang == "ar" {
			status = " · " + report.Word(lang, "status", f.Status)
		}
	}
	fmt.Fprintf(&b, "**%s %d** · %s · %s%s\n\n", sevBadge(lang, f.Severity), f.Score, f.Rule, f.Title, status)
	b.WriteString(arrow(lang, code(f.Entry)+" → "+code(f.Jewel)) + "\n\n")
	b.WriteString(fix(f, lang))
	fmt.Fprintf(&b, "<sub>%s %s</sub>\n\n", words[lang]["fingerprint"], code(f.Fingerprint))
	return b.String()
}

// sevBadge: a severity as a finding's badge (HIGH, or its Arabic word).
func sevBadge(lang, s string) string {
	if lang == "ar" {
		return sevWords[lang][s]
	}
	return strings.ToUpper(s)
}

// arrow keeps "a → b" left to right in the Arabic report (an isolate,
// invisible): in a right-to-left paragraph it would be drawn "b ← a".
func arrow(lang, s string) string {
	if lang == "ar" {
		return report.IsolateLTR(s)
	}
	return s
}

// change is one change of a fix: what it does, or, when no edit was
// generated (Why is then empty), what to change by hand; never an empty
// line (item 28).
func change(c *schema.Change, lang string) string {
	l, kind, side := words[lang], report.Word(lang, "verb", c.Kind), report.Word(lang, "side", c.Side)
	switch {
	case c.Why != "":
		return fmt.Sprintf("- %s: %s\n", kind, code(c.Why))
	case c.TODO != "":
		return fmt.Sprintf(l["changeTodo"]+"\n", kind, side, code(c.Edge), c.TODO)
	}
	return fmt.Sprintf(l["changeSide"]+"\n", kind, side, code(c.Edge))
}

// fix is the recommended fix: the first verified fix when the report has
// them (scan --fixes), otherwise the cheapest cut, not yet verified.
func fix(f *schema.Finding, lang string) string {
	l := words[lang]
	if f.NoFix {
		return l["noFixMsg"] + "\n\n"
	}
	if rm := f.Remediation; rm != nil && len(rm.Fixes) > 0 {
		x := rm.Fixes[0]
		verified := l["notVerified"]
		if x.VerifiedInMemory && x.VerifiedOnFiles {
			verified = l["verifiedBoth"]
		}
		var b strings.Builder
		fmt.Fprintf(&b, l["recFix"]+"\n", report.Word(lang, "strategy", x.Strategy), verified)
		for i := range x.Changes {
			b.WriteString(change(&x.Changes[i], lang))
		}
		if x.Suggestion != "" {
			fmt.Fprintf(&b, "- %s\n", code(x.Suggestion))
		}
		return b.String() + "\n"
	}
	if len(f.Fix) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, l["recCut"]+"\n", f.CutCost)
	for i := range f.Fix {
		b.WriteString(fixStep(&f.Fix[i], lang))
	}
	return b.String() + "\n"
}

// fixStep is one step of the recommended fix: one change, every edge it
// breaks (item 43), and what it holds only with (item 41).
func fixStep(s *schema.FixStep, lang string) string {
	l := words[lang]
	if s.Kind == "resolve" {
		return fmt.Sprintf(l["resolveStep"]+"\n", code(s.Policy), code(s.Resolve))
	}
	breaks := code(s.Edge)
	if len(s.Edges) > 1 {
		parts := make([]string, len(s.Edges))
		for i, e := range s.Edges {
			parts[i] = code(e)
		}
		breaks = strings.Join(parts, ", ")
	}
	out := fmt.Sprintf(l["grantStep"]+"\n", report.Word(lang, "verb", s.Kind), code(s.Policy), report.Word(lang, "side", s.Side), s.Cost, breaks)
	for _, r := range s.Requires {
		out += fmt.Sprintf("  - %s\n", r.Text())
	}
	return out
}

func postureRow(f *schema.Finding, lang string) string {
	return fmt.Sprintf("| %s | %d | %s %s | %s |\n", sevBadge(lang, f.Severity), f.Score, f.Rule, strings.ReplaceAll(f.Title, "|", `\|`), code(f.Resource))
}

func coverage(b *strings.Builder, r *schema.Report, lang string) {
	l, c := words[lang], r.Coverage
	fmt.Fprintf(b, l["coverage"]+"\n\n"+l["coverageMsg"]+"\n",
		c.Collected, len(c.Gaps), c.GapsOverTolerance, r.Graph.Nodes, r.Graph.Edges)
	for _, n := range c.Notes {
		fmt.Fprintf(b, "- %s %s\n", report.Word(lang, "note", n.Kind), code(n.Subject))
	}
}

// findings renders the attack paths, then the misconfigurations, within
// budget bytes (the room left by the fixed parts and the "more" line),
// and says how many did not fit.
func findings(fs []schema.Finding, budget int, lang string) string {
	l := words[lang]
	var paths, posture []string
	for i := range fs {
		if fs[i].Resource == "" {
			paths = append(paths, pathBlock(&fs[i], lang))
		} else {
			posture = append(posture, postureRow(&fs[i], lang))
		}
	}
	var body strings.Builder
	shown := 0
	add := func(items []string) bool {
		for _, s := range items {
			if body.Len()+len(s) > budget {
				return false
			}
			body.WriteString(s)
			shown++
		}
		return true
	}
	full := true
	if len(fs) > 0 {
		body.WriteString(l["details"] + "\n\n")
	}
	if len(paths) > 0 {
		body.WriteString(l["paths"] + "\n\n")
		full = add(paths)
	}
	if full && len(posture) > 0 {
		body.WriteString(l["posture"] + "\n\n| " + l["severity"] + " | " + l["score"] + " | " + l["rule"] + " | " + l["resource"] + " |\n|---|---|---|---|\n")
		add(posture)
		body.WriteString("\n")
	}
	if more := len(fs) - shown; more > 0 {
		fmt.Fprintf(&body, "\n"+l["more"]+"\n\n", more)
	}
	return body.String()
}
