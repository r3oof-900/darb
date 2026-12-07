package serve

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/export"
)

// The page words every code the server sends it, in English and in
// Arabic: a scan's phases and log lines (and an error event's code), and
// an export's source, steps, reasons and owner kinds. The codes are the
// constants of internal/serve and internal/export whose names start with
// these prefixes, each with the prefix of its key in web/js/i18n.js; a
// new constant is checked without being listed here.
// js: the code is also one of web/js/export.js's allow-lists.
var codeKeys = []struct {
	dir, prefix, key string
	js               bool
}{
	{".", "Phase", "phase_", false},
	{".", "Code", "log_", false},
	{".", "LLM", "llmCode_", false},
	{".", "Time", "exportNote_", true},
	{".", "Label", "exportSrc_", true},
	{"../export", "Step", "exportStep_", true},
	{"../export", "Why", "exportWhy_", true},
}

func TestEveryCodeIsTranslated(t *testing.T) {
	t.Parallel()
	en, ar := i18nKeys(t)
	page, err := os.ReadFile("web/js/export.js")
	if err != nil {
		t.Fatal(err)
	}
	check := func(code, key string, js bool) {
		t.Helper()
		if !en[key] {
			t.Errorf("%s: no English %s in web/js/i18n.js", code, key)
		}
		if !ar[key] {
			t.Errorf("%s: no Arabic %s in web/js/i18n.js", code, key)
		}
		// The page knows the code (its allow-list), not only its key.
		if js && !strings.Contains(string(page), strconv.Quote(code)) {
			t.Errorf("%s: web/js/export.js does not know the code %q", code, code)
		}
	}
	n := 0
	for _, c := range codeKeys {
		for _, v := range constants(t, c.dir, c.prefix) {
			check(v, c.key+v, c.js)
			n++
		}
	}
	for _, k := range export.OwnerKinds {
		check(k, "exportKind_"+k, true)
		n++
	}
	if n < 20 {
		t.Errorf("found %d codes: the constants were not read", n)
	}
}

// constants: the string constants of the package in dir (its test files
// aside) whose names start with prefix.
func constants(t *testing.T, dir, prefix string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range vs.Names {
					if !strings.HasPrefix(name.Name, prefix) || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, v)
				}
			}
		}
	}
	if len(out) == 0 {
		t.Errorf("no constant %s* in %s", prefix, dir)
	}
	return out
}

// i18nKeys: the keys of web/js/i18n.js's English and Arabic tables.
func i18nKeys(t *testing.T) (en, ar map[string]bool) {
	t.Helper()
	src, err := os.ReadFile("web/js/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	key := regexp.MustCompile(`^ {4}([A-Za-z_][A-Za-z0-9_]*)\s*:`)
	en, ar = map[string]bool{}, map[string]bool{}
	var cur map[string]bool
	for _, line := range strings.Split(string(src), "\n") {
		switch {
		case line == "  en: {":
			cur = en
		case line == "  ar: {":
			cur = ar
		case line == "  }," || line == "  }" || line == "};":
			cur = nil
		case cur != nil:
			if m := key.FindStringSubmatch(line); m != nil {
				cur[m[1]] = true
			}
		}
	}
	if len(en) < 100 || len(ar) < 100 {
		t.Fatalf("read %d English and %d Arabic keys: i18n.js's layout changed", len(en), len(ar))
	}
	return en, ar
}
