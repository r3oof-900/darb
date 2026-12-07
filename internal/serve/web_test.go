package serve

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every button has a name: text of its own or an aria-label. In
// index.html, a button's text (data-t) or its data-t-aria; in the scripts,
// each el("button", …) has a text, an aria-label or a translated child.
func TestEveryButtonIsNamed(t *testing.T) {
	html, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	tag := regexp.MustCompile(`(?s)<button([^>]*)>(.*?)</button>`)
	text := regexp.MustCompile(`<[^>]*>`)
	n := 0
	for _, m := range tag.FindAllStringSubmatch(string(html), -1) {
		n++
		named := strings.Contains(m[1], "aria-label=") || strings.Contains(m[1], "data-t-aria=") ||
			strings.TrimSpace(text.ReplaceAllString(m[2], "")) != ""
		if !named {
			t.Errorf("index.html: a button with neither text nor aria-label: <button%s>", m[1])
		}
	}
	if n < 5 {
		t.Fatalf("read %d buttons in index.html: its layout changed", n)
	}

	files, err := filepath.Glob("web/js/*.js")
	if err != nil {
		t.Fatal(err)
	}
	named := regexp.MustCompile(`\btext:|"aria-label"|\bt\(|\btx\(`)
	n = 0
	for _, f := range append(files, "web/app.js") {
		src, err := os.ReadFile(f) //nolint:gosec // G304: a file of the page's own
		if err != nil {
			t.Fatal(err)
		}
		s := string(src)
		for _, at := range regexp.MustCompile(`el\(\s*"button"`).FindAllStringIndex(s, -1) {
			n++
			call := callAt(s, at[0]+len("el"))
			if !named.MatchString(call) {
				t.Errorf("%s: a button with neither text nor aria-label:\n%s", f, call)
			}
		}
	}
	if n < 10 {
		t.Fatalf("found %d buttons the scripts make: their layout changed", n)
	}
}

// callAt: the text of the call whose "(" is at s[open], to its ")".
func callAt(s string, open int) string {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[open : i+1]
			}
		}
	}
	return s[open:]
}
