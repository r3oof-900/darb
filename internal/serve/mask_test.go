package serve

import (
	"regexp"
	"strings"
	"testing"
)

// fixedText: a write t() masks already, a number num() formats (with
// separators), the version, or the page's own words (a dash).
var fixedText = regexp.MustCompile(`\.textContent = (t\(.*\)|num\(.*\)|"—"|"darb " \+ state\.status\.version|\S+ \? t\("\w+"\) : t\("\w+"\));$`)

// The page masks account IDs where it writes text (10.6, before AWS keys
// are entered from the page): every text and child of el() and svg(), the
// attributes a person reads, every t() and tx() string, the notice and the
// fix's title; with the rule of internal/report.MaskAccountIDs.
func TestPageMasksAccountIDs(t *testing.T) {
	src := textAssets(t)
	for file, uses := range map[string][]string{
		"js/dom.js": {
			`export function maskAccounts(s)`,
			`run.length === 12 && !letter(all[at - 1]) && !letter(all[at + run.length]) ? "XXXX…" + run.slice(8) : run`,
			`node.textContent = maskAccounts(text);`,
			`node.append(k instanceof Node ? k : maskAccounts(k));`,
			`READ.has(k) ? maskAccounts(v) : String(v)`,
			`const READ = new Set(["title", "aria-label", "alt", "placeholder"]);`,
		},
		"js/i18n.js":     {`return maskAccounts(s.replace(`, `.map((x) => (typeof x === "string" ? maskAccounts(x) : x))`},
		"app.js":         {`n.textContent = maskAccounts(text);`},
		"js/overview.js": {`textContent = maskAccounts(ruleTitle(p.rule, p.title));`},
	} {
		for _, u := range uses {
			if !strings.Contains(src[file], u) {
				t.Errorf("%s: no %q", file, u)
			}
		}
	}
	// No other way to write text: every textContent is one of the above or
	// a fixed word of the page (t()).
	for name, s := range src {
		for _, line := range strings.Split(s, "\n") {
			if strings.Contains(line, ".textContent =") && !strings.Contains(line, "maskAccounts(") && !fixedText.MatchString(line) {
				t.Errorf("%s: text written without masking: %s", name, strings.TrimSpace(line))
			}
		}
	}
}
