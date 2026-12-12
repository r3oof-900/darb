package export

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
	"pgregory.net/rapid"
)

// allowed: the programs and builtins aws.sh calls. Anything else (a name
// that escaped its quotes or its comment) fails.
var allowed = map[string]bool{
	"set": true, "[": true, "echo": true, "exit": true, "command": true, "cd": true, "dirname": true,
	"jq": true, "diff": true, "shift": true, "printf": true, "true": true, "darb_norm": true, "darb_check": true, "aws": true,
}

// params: the only variables the script expands.
var params = map[string]bool{"PROFILE": true, "want": true, "want_n": true, "got_n": true, "0": true, "1": true, "@": true}

// fixedLit: an unquoted part of an aws argument: a fixed word, a flag and
// its "=", or the \' of a quote closed and reopened (Quote).
var fixedLit = regexp.MustCompile(`^(aws|[a-z][a-z0-9-]*|--[a-z][a-z0-9-]*=?|\\')$`)

const profileValue = "PROFILE-OF-THE-TEST"

// script is a parsed script: the variables it sets and each aws command
// it runs (directly, or as darb_check's read command), every word expanded
// as bash would. It fails the test on anything the script must not hold.
type script struct {
	assigns map[string]string
	aws     [][]string
	checks  []string // darb_check's first argument, in order
}

func parse(t *testing.T, name, src string) *script {
	t.Helper()
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), name)
	if err != nil {
		t.Fatalf("%s does not parse: %v\n%s", name, err, src)
	}
	cfg := &expand.Config{Env: expand.ListEnviron("PROFILE=" + profileValue)}
	s := &script{assigns: map[string]string{}}
	var cmdSubst, procSubst int
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CmdSubst:
			cmdSubst++
		case *syntax.ProcSubst:
			procSubst++
			// Only to show a diff: printf of a variable already read. The
			// read command never runs in one (its failure would not stop
			// the script).
			syntax.Walk(n, func(m syntax.Node) bool {
				if c, ok := m.(*syntax.CallExpr); ok && len(c.Args) > 0 && c.Args[0].Lit() != "printf" {
					t.Errorf("%s runs %q in a process substitution at %s", name, c.Args[0].Lit(), c.Pos())
				}
				return true
			})
		case *syntax.ArithmExp, *syntax.ExtGlob, *syntax.BraceExp, *syntax.Subshell:
			t.Errorf("%s holds a %T at %s", name, n, n.Pos())
		case *syntax.ParamExp:
			if n.Param == nil || !params[n.Param.Value] || n.Exp != nil || n.Repl != nil || n.Index != nil || n.Slice != nil || n.Excl || n.Length {
				t.Errorf("%s expands something other than a known variable at %s", name, n.Pos())
			}
		case *syntax.CallExpr:
			s.call(t, name, cfg, n)
		}
		return true
	})
	// darb_check's two reads into variables and its two printfs of a diff,
	// cd "$(dirname -- "$0")": nothing else runs a command.
	if name == "aws.sh" && (cmdSubst != 3 || procSubst != 2) {
		t.Errorf("aws.sh holds %d command and %d process substitutions, want 3 and 2", cmdSubst, procSubst)
	}
	if name != "aws.sh" && cmdSubst+procSubst > 0 {
		t.Errorf("%s holds a substitution", name)
	}
	return s
}

func (s *script) call(t *testing.T, name string, cfg *expand.Config, c *syntax.CallExpr) {
	t.Helper()
	for _, a := range c.Assigns {
		if a.Name.Value == "want_n" || a.Name.Value == "got_n" {
			continue // darb_check's reads (counted as command substitutions)
		}
		if len(c.Args) > 0 || (a.Name.Value != "PROFILE" && a.Name.Value != "REGION") || a.Value == nil {
			t.Errorf("%s sets %s at %s", name, a.Name.Value, a.Pos())
			continue
		}
		s.assigns[a.Name.Value] = literal(t, cfg, a.Value)
	}
	if len(c.Args) == 0 {
		return
	}
	prog := c.Args[0].Lit()
	if isAllArgs(c.Args[0]) {
		return // "$@" in darb_check: the read command it was given, checked where it is given
	}
	if !allowed[prog] {
		t.Errorf("%s calls %q at %s", name, prog, c.Pos())
		return
	}
	args := c.Args
	switch prog {
	case "darb_check":
		if len(args) < 3 || args[2].Lit() != "aws" {
			t.Errorf("%s: darb_check without a read command at %s", name, c.Pos())
			return
		}
		s.checks = append(s.checks, literal(t, cfg, args[1]))
		args = args[2:]
	case "aws":
	default:
		return
	}
	var words []string
	for _, w := range args {
		for _, p := range w.Parts {
			if !safePart(p) {
				t.Errorf("%s: an aws argument holds a %T at %s", name, p, p.Pos())
			}
		}
		words = append(words, literal(t, cfg, w))
	}
	s.aws = append(s.aws, words)
}

// safePart: a literal (fixedLit), a single-quoted string (not $'...'), or
// "$PROFILE".
func safePart(p syntax.WordPart) bool {
	switch p := p.(type) {
	case *syntax.Lit:
		return fixedLit.MatchString(p.Value)
	case *syntax.SglQuoted:
		return !p.Dollar
	case *syntax.DblQuoted:
		if p.Dollar || len(p.Parts) != 1 {
			return false
		}
		pe, ok := p.Parts[0].(*syntax.ParamExp)
		return ok && pe.Param != nil && pe.Param.Value == "PROFILE"
	}
	return false
}

// isAllArgs: the word is "$@".
func isAllArgs(w *syntax.Word) bool {
	if len(w.Parts) != 1 {
		return false
	}
	q, ok := w.Parts[0].(*syntax.DblQuoted)
	if !ok || len(q.Parts) != 1 {
		return false
	}
	pe, ok := q.Parts[0].(*syntax.ParamExp)
	return ok && pe.Param != nil && pe.Param.Value == "@"
}

// literal: the word as bash reads it, quotes removed; it must stay one
// word.
func literal(t *testing.T, cfg *expand.Config, w *syntax.Word) string {
	t.Helper()
	v, err := expand.Fields(cfg, w)
	if err != nil || len(v) != 1 {
		t.Errorf("expand %q: %q, %v", w.Lit(), v, err)
		return ""
	}
	return v[0]
}

// The commands each step must run, as bash reads them: the names exactly
// as given, each one word.
func wantCommands(in *Input) (aws [][]string, checks []string) {
	for i, p := range in.Fix.Policies {
		k, file := p.OwnerKind, fmt.Sprintf("%02d-%s-%s-%s.json", i+1, p.OwnerKind, slug(p.OwnerName), slug(p.Name))
		owner, name := "--"+k+"-name="+p.OwnerName, "--policy-name="+p.Name
		prof := "--profile=" + profileValue
		aws = append(aws, []string{"aws", "iam", "get-" + k + "-policy", prof, owner, name, "--query=PolicyDocument", "--output=json"})
		if p.After == "" {
			aws = append(aws, []string{"aws", "iam", "delete-" + k + "-policy", prof, owner, name})
		} else {
			aws = append(aws, []string{"aws", "iam", "put-" + k + "-policy", prof, owner, name, "--policy-document=file://policies/" + file})
		}
		checks = append(checks, "before/"+file)
	}
	return aws, checks
}

// The golden test of malicious names: aws.sh parses as bash, calls only
// what it should, runs exactly the commands of the steps with each name
// one word, byte for byte, and sets PROFILE and REGION to the names given;
// plan.md's undo block parses the same way.
func TestShellHoldsTheNamesAsData(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]*Input{"realistic": realistic(), "malicious": malicious(), "revoke": revokeAll()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files, err := Build(in)
			if err != nil {
				t.Fatal(err)
			}
			s := parse(t, "aws.sh", string(fileOf(t, files, "aws.sh")))
			aws, checks := wantCommands(in)
			if !slices.EqualFunc(s.aws, aws, slices.Equal) {
				t.Errorf("aws.sh runs\n%q\nwant\n%q", s.aws, aws)
			}
			if !slices.Equal(s.checks, checks) {
				t.Errorf("aws.sh checks %q, want %q", s.checks, checks)
			}
			if s.assigns["PROFILE"] != in.Source.Profile || s.assigns["REGION"] != in.Source.Region || len(s.assigns) != 2 {
				t.Errorf("aws.sh sets %q", s.assigns)
			}

			undo := parse(t, "plan.md undo", undoBlock(t, string(fileOf(t, files, "plan.md"))))
			var want [][]string
			for i := len(in.Fix.Policies) - 1; i >= 0; i-- {
				p := in.Fix.Policies[i]
				file := fmt.Sprintf("%02d-%s-%s-%s.json", i+1, p.OwnerKind, slug(p.OwnerName), slug(p.Name))
				want = append(want, []string{
					"aws", "iam", "put-" + p.OwnerKind + "-policy", "--profile=" + profileValue,
					"--" + p.OwnerKind + "-name=" + p.OwnerName, "--policy-name=" + p.Name, "--policy-document=file://before/" + file,
				})
			}
			if !slices.EqualFunc(undo.aws, want, slices.Equal) {
				t.Errorf("plan.md undoes with\n%q\nwant\n%q", undo.aws, want)
			}
		})
	}
}

func revokeAll() *Input {
	in := malicious()
	in.Fix.Policies[0].After = ""
	in.AllowRevoke = true
	return in
}

// undoBlock: the bash block of plan.md's Undo section, its fence however
// long the names made it.
func undoBlock(t *testing.T, plan string) string {
	t.Helper()
	_, after, ok := strings.Cut(plan, "\n## Undo\n")
	if !ok {
		t.Fatal("plan.md has no Undo section")
	}
	lines := strings.Split(after, "\n")
	for i, l := range lines {
		fence := strings.TrimSuffix(l, "bash")
		if fence == l || strings.Trim(fence, "`") != "" || len(fence) < 3 {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			if lines[j] == fence {
				return strings.Join(lines[i+1:j], "\n")
			}
		}
	}
	t.Fatal("plan.md's Undo section has no closed bash block")
	return ""
}

// Quote holds any text as one word, byte for byte (NUL aside: a shell
// string cannot hold it).
func TestQuoteRoundTrips(t *testing.T) {
	t.Parallel()
	cfg := &expand.Config{}
	rapid.Check(t, func(rt *rapid.T) {
		s := strings.ReplaceAll(rapid.String().Draw(rt, "s"), "\x00", "")
		f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader("x "+Quote(s)+"\n"), "")
		if err != nil {
			rt.Fatalf("Quote(%q) = %s does not parse: %v", s, Quote(s), err)
		}
		if len(f.Stmts) != 1 {
			rt.Fatalf("Quote(%q) = %s makes %d commands", s, Quote(s), len(f.Stmts))
		}
		c, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
		if !ok || len(c.Args) != 2 {
			rt.Fatalf("Quote(%q) = %s is not one word", s, Quote(s))
		}
		got, err := expand.Fields(cfg, c.Args[1])
		if err != nil || len(got) != 1 || got[0] != strings.ReplaceAll(s, "\r\n", "\n") {
			rt.Fatalf("Quote(%q) reads back as %q (%v)", s, got, err)
		}
	})
}

// A comment line and a code span stay one line, whatever the text.
func TestCommentAndCodeStayOneLine(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		s := rapid.String().Draw(rt, "s")
		var b strings.Builder
		comment(&b, s)
		f, err := syntax.NewParser(syntax.KeepComments(true)).Parse(strings.NewReader(b.String()), "")
		if err != nil || len(f.Stmts) != 0 {
			rt.Fatalf("comment(%q) = %q is not comments only (%v)", s, b.String(), err)
		}
		if got := strings.Count(b.String(), "\n"); got != strings.Count(s, "\n")+1 {
			rt.Fatalf("comment(%q) has %d lines", s, got)
		}
		c := code(s)
		if strings.ContainsAny(c, "\n\r") {
			rt.Fatalf("code(%q) = %q spans lines", s, c)
		}
		fence := strings.Repeat("`", longestRun(c, '`'))
		if !strings.HasPrefix(c, fence) || !strings.HasSuffix(c, fence) || longestRun(strings.Trim(c, "`"), '`') >= len(fence) {
			rt.Fatalf("code(%q) = %q: a run inside is as long as its fence", s, c)
		}
	})
}
