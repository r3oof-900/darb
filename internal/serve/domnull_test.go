package serve

import (
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
)

// nativeAdd: the DOM's own ways to add children. Unlike dom.js's el(),
// each writes a null argument as the text "null".
var nativeAdd = regexp.MustCompile(`\.(?:append|prepend|replaceChildren|before|after)\(`)

// maybeNull: an argument that may be null (cond ? x : null).
var maybeNull = regexp.MustCompile(`[?:]\s*null\b`)

// The panel never shows "null": a native append gets no argument that may
// be null; one built inside el(), present() or a filtered list is dropped.
func TestNativeAppendGetsNoNull(t *testing.T) {
	for name, s := range textAssets(t) {
		if path.Ext(name) != ".js" {
			continue
		}
		for _, at := range nativeAdd.FindAllStringIndex(s, -1) {
			if top := topLevel(s, at[1]); maybeNull.MatchString(top) {
				t.Errorf("%s:%d: a native append may get null: %.80q", name, strings.Count(s[:at[0]], "\n")+1, top)
			}
		}
	}
}

// topLevel: the arguments of the call opened before i, without what is
// nested in them (brackets, and string literals) and up to its ")".
func topLevel(s string, i int) string {
	var b strings.Builder
	depth := 0
	for ; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\'' || c == '`':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			i = j
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				return b.String()
			}
			depth--
		case depth == 0:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sevWords: the Arabic severity words of i18n.js (its sev table).
var sevWords = regexp.MustCompile(`sev: \{ critical: "([^"]+)", high: "([^"]+)", medium: "([^"]+)", low: "([^"]+)", info: "([^"]+)" \}`)

// The panel names a severity in Arabic as the reports do (feminine, as
// "خطورة"): a badge on the overview and a row in a report say one word.
func TestArabicSeverityWordsAreTheReports(t *testing.T) {
	src, err := os.ReadFile("web/js/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	all := sevWords.FindAllStringSubmatch(string(src), -1)
	if len(all) != 2 {
		t.Fatalf("%d sev tables in i18n.js, want English and Arabic", len(all))
	}
	want := []string{"حرجة", "عالية", "متوسطة", "منخفضة", "معلومة"}
	for i, w := range want {
		if got := all[1][i+1]; got != w {
			t.Errorf("Arabic severity %d: %q, want %q (the reports' word)", i, got, w)
		}
	}
}
