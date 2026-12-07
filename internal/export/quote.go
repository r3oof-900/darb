package export

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Quote is the one way a value enters a script: in single quotes, where
// the shell expands nothing ($, `, \, ;, newlines are all literal), each
// single quote inside closed, escaped and reopened ('\”). Every name an
// export writes into aws.sh (a role, user, group, policy, bucket, key,
// namespace, context, path or ARN) goes through it; no command is built by
// joining raw text.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// word: the fixed parts of a command (the program, its subcommands, its
// flags), which darb writes itself and which never hold a name.
var word = regexp.MustCompile(`^(aws|[a-z][a-z0-9-]*|--[a-z][a-z0-9-]*)$`)

// command is a command line: fixed words, then flags with their values.
type command struct {
	words []string
	args  []string
	err   error
}

func newCommand(words ...string) *command {
	c := &command{}
	for _, w := range words {
		if !word.MatchString(w) {
			c.err = fmt.Errorf("export: %q is not a fixed word of a command", w)
		}
	}
	c.words = words
	return c
}

// flag adds --flag='value': the value is quoted and joined to its flag, so
// a value that starts with "--" is never read as a flag.
func (c *command) flag(flag, value string) *command {
	if !word.MatchString(flag) || !strings.HasPrefix(flag, "--") {
		c.err = fmt.Errorf("export: %q is not a flag", flag)
	}
	c.args = append(c.args, flag+"="+Quote(value))
	return c
}

// profile adds --profile="$PROFILE": the variable the script sets at its
// top (a name only).
func (c *command) profile() *command {
	c.args = append(c.args, `--profile="$PROFILE"`)
	return c
}

func (c *command) String() string {
	return strings.Join(append(append([]string{}, c.words...), c.args...), " ")
}

// commentText makes text safe on a comment line: a control character (a
// newline would end the comment and start a command) is written as an
// escape, \n or \u....
func commentText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsControl(r) || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// comment writes text as comment lines, each "# " and safe (commentText).
func comment(b *strings.Builder, text string) {
	for _, line := range strings.Split(text, "\n") {
		b.WriteString(strings.TrimRight("# "+commentText(line), " "))
		b.WriteByte('\n')
	}
}

// code is s as a Markdown code span: control characters escaped, between
// backticks one longer than its longest run of backticks (CommonMark), so
// no name closes it early.
func code(s string) string {
	s = commentText(s)
	fence := strings.Repeat("`", longestRun(s, '`')+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + s + fence
}

// codeBlock is lines as a fenced Markdown block, its fence longer than any
// run of backticks in them.
func codeBlock(lang string, lines []string) string {
	body := strings.Join(lines, "\n")
	fence := strings.Repeat("`", max(3, longestRun(body, '`')+1))
	return fence + lang + "\n" + body + "\n" + fence + "\n"
}

func longestRun(s string, c rune) int {
	longest, run := 0, 0
	for _, r := range s {
		if r == c {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return longest
}

// slug is a name as part of a file name: lower-case letters, digits and
// single hyphens, at most 40 characters ("x" when nothing is left).
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= 40 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "x"
	}
	return out
}
