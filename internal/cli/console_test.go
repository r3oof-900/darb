package cli

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// 10.4: the console report, read as a terminal user reads it.

// consoleRun is darb scan on scenario 01 with the terminal and the
// environment given (term: standard output is a terminal).
func consoleRun(t *testing.T, term bool, env map[string]string, extra ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	e := &Env{
		Getenv:   func(k string) string { return env[k] },
		Terminal: func(io.Writer) bool { return term },
	}
	args := append([]string{"scan", fixtures + "01_classic/vulnerable"}, extra...)
	if code := RunWith(context.Background(), args, &out, &errOut, e); code != ExitFindings {
		t.Fatalf("scan: %d %s", code, errOut.String())
	}
	return out.String()
}

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

// The report's parts in order: the header, the severity table, the
// findings table, each finding with its path as a tree, and the exit
// code with its reason last.
func TestConsoleReportLayout(t *testing.T) {
	out := consoleRun(t, false, nil)
	order := []string{
		"darb ", "source:", "SEVERITY  FINDINGS", "critical  1",
		"FINDINGS", "#  SEVERITY  SCORE  RULE", "FROM → TO", "FIX COST",
		"#1 [CRITICAL 729] DARB-PATH-001",
		"    ├─ RUNS_AS ", "    ├─ ASSUMES ", "    └─ CAN_READ_PLAINTEXT ",
		"fix (cost 1):", "alternative:",
		"exit code 1: 2 finding(s) at or above high",
	}
	at := 0
	for _, want := range order {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Fatalf("%q missing (or out of order) after byte %d:\n%s", want, at, out)
		}
		at += i + len(want)
	}
	if strings.TrimSpace(out[at:]) != "" {
		t.Errorf("text after the exit code line: %q", out[at:])
	}
	// The tree: one branch per step, └─ only on the last.
	if n := strings.Count(out, "└─ "); n != strings.Count(out, "#1 [") {
		t.Errorf("%d last branches", n)
	}
}

// The same input gives the same text (the header's version aside, nothing
// in it depends on the time or the machine).
func TestConsoleIsDeterministic(t *testing.T) {
	a, b := consoleRun(t, false, nil), consoleRun(t, false, nil)
	if a != b {
		t.Fatal("two runs differ")
	}
}

// Colours only on a terminal, and never with NO_COLOR or --no-color; the
// text is the same with and without them.
func TestConsoleColours(t *testing.T) {
	plain := consoleRun(t, false, nil)
	coloured := consoleRun(t, true, nil)
	if ansi.MatchString(plain) {
		t.Error("colours when the output is not a terminal")
	}
	if !ansi.MatchString(coloured) {
		t.Fatal("no colours on a terminal")
	}
	if ansi.ReplaceAllString(coloured, "") != plain {
		t.Error("the coloured text is not the plain text with colours")
	}
	if ansi.MatchString(consoleRun(t, true, map[string]string{"NO_COLOR": "1"})) {
		t.Error("colours with NO_COLOR")
	}
	if ansi.MatchString(consoleRun(t, true, nil, "--no-color")) {
		t.Error("colours with --no-color")
	}
}

// COLUMNS bounds the findings table: a long cell is cut with "…", and no
// table line is wider than the terminal.
func TestConsoleRespectsColumns(t *testing.T) {
	out := consoleRun(t, false, map[string]string{"COLUMNS": "80"})
	table := between(t, out, "#  SEVERITY", "\n\n")
	if !strings.Contains(table, "…") {
		t.Errorf("no cell cut at 80 columns:\n%s", table)
	}
	for _, l := range strings.Split(table, "\n") {
		if n := utf8.RuneCountInString(l); n > 80 {
			t.Errorf("%d columns: %q", n, l)
		}
	}
	wide := between(t, consoleRun(t, false, map[string]string{"COLUMNS": "400"}), "#  SEVERITY", "\n\n")
	if strings.Contains(wide, "…") {
		t.Errorf("a cell cut at 400 columns:\n%s", wide)
	}
}

func between(t *testing.T, s, from, to string) string {
	t.Helper()
	i := strings.Index(s, from)
	if i < 0 {
		t.Fatalf("no %q in:\n%s", from, s)
	}
	s = s[i:]
	if j := strings.Index(s, to); j >= 0 {
		s = s[:j]
	}
	return s
}
