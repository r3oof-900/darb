package webrun

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// jsDir: the page's scripts, as darb serve embeds them.
var jsDir = filepath.Join("..", "serve", "web", "js")

// The counts each plural text is tried with: one of each Arabic category
// (zero, one, two, few, many, other), as Intl.PluralRules("ar") says.
var pluralCounts = []int{0, 1, 2, 3, 11, 100}

// pluralRunner loads web/js/i18n.js in node with the language asked for and
// prints each text for each count, as the page writes it (t).
const pluralRunner = `globalThis.localStorage = { getItem: (k) => (k === "darb-lang" ? process.argv[2] : null), setItem() {} };
const { t } = await import("./i18n.js");
const out = {};
for (const k of JSON.parse(process.argv[3])) {
  out[k] = JSON.parse(process.argv[4]).map((n) => t(k, { n }));
}
console.log(JSON.stringify(out));
`

// pluralKeys: the keys of a language's table whose text has a form for
// each plural category, and the categories each has.
func pluralKeys(t *testing.T) (en, ar map[string][]string) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(jsDir, "i18n.js")) //nolint:gosec // G304: a file of the page's own
	if err != nil {
		t.Fatal(err)
	}
	key := regexp.MustCompile(`^ {4}([A-Za-z_][A-Za-z0-9_]*): \{ ((?:zero|one): .*) \},$`)
	cat := regexp.MustCompile(`(?:^|, )(zero|one|two|few|many|other): "`)
	en, ar = map[string][]string{}, map[string][]string{}
	var cur map[string][]string
	for _, line := range strings.Split(string(src), "\n") {
		switch {
		case line == "  en: {":
			cur = en
		case line == "  ar: {":
			cur = ar
		case line == "  }," || line == "};":
			cur = nil
		case cur != nil:
			if m := key.FindStringSubmatch(line); m != nil {
				for _, c := range cat.FindAllStringSubmatch(m[2], -1) {
					cur[m[1]] = append(cur[m[1]], c[1])
				}
			}
		}
	}
	if len(en) < 10 {
		t.Fatalf("read %d plural texts: i18n.js's layout changed", len(en))
	}
	return en, ar
}

// runPlurals: every plural text of lang for each of pluralCounts, from node.
func runPlurals(t *testing.T, node, dir, lang string, keys []string) map[string][]string {
	t.Helper()
	k, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	n, err := json.Marshal(pluralCounts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "run.mjs", lang, string(k), string(n)) //nolint:gosec // G204: node from PATH, a script of the test's own
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("node (%s): %v", lang, err)
	}
	var got map[string][]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("node (%s): %v\n%s", lang, err, out)
	}
	return got
}

// Every text with a count has the forms of its language's plural rules
// (Intl.PluralRules: Arabic zero, one, two, few, many, other; English one,
// other), and the page writes each count in its form: run in node on the
// page's own i18n.js.
func TestPluralForms(t *testing.T) {
	en, ar := pluralKeys(t)
	enKeys, arKeys := sortedKeys(en), sortedKeys(ar)
	if !slices.Equal(enKeys, arKeys) {
		t.Fatalf("plural texts differ between the languages:\nen %v\nar %v", enKeys, arKeys)
	}
	for _, k := range arKeys {
		if got := strings.Join(ar[k], " "); got != "zero one two few many other" {
			t.Errorf("ar %s has the forms %q, want zero one two few many other", k, got)
		}
		if got := strings.Join(en[k], " "); got != "one other" {
			t.Errorf("en %s has the forms %q, want one other", k, got)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("DARB_REQUIRE_NODE") != "" {
			t.Fatal("node is not on PATH: the plural texts are not run")
		}
		t.Skip("node is not on PATH")
	}
	dir := t.TempDir()
	for _, f := range []string{"i18n.js", "dom.js"} {
		data, err := os.ReadFile(filepath.Join(jsDir, f)) //nolint:gosec // G304: a file of the page's own
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), data, 0o600); err != nil { //nolint:gosec // G703: one of two fixed names, in the test's own directory
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "run.mjs"), []byte(pluralRunner), 0o600); err != nil {
		t.Fatal(err)
	}

	got := map[string]map[string][]string{"en": runPlurals(t, node, dir, "en", enKeys), "ar": runPlurals(t, node, dir, "ar", arKeys)}
	for lang, texts := range got {
		for _, k := range arKeys {
			for i, s := range texts[k] {
				n := pluralCounts[i]
				if strings.Contains(s, "{n}") {
					t.Errorf("%s %s(%d) = %q: {n} left", lang, k, n, s)
				}
				// The count is written as a number from 3 on (and always in
				// English but for one); Arabic words zero, one and two.
				if (n >= 3 || lang == "en" && n != 1) && !strings.Contains(s, strconv.Itoa(n)) {
					t.Errorf("%s %s(%d) = %q: no %d", lang, k, n, s, n)
				}
			}
		}
	}

	want := map[string][]string{
		"attackPathsN": {"لا مسارات هجوم", "مسار هجوم واحد", "مسارا هجوم", "3 مسارات هجوم", "11 مسار هجوم", "100 مسار هجوم"},
		"changesN":     {"لا تغييرات", "تغيير واحد", "تغييران", "3 تغييرات", "11 تغييراً", "100 تغيير"},
		"coverageGaps": {"لا فجوات تغطية", "فجوة تغطية واحدة", "فجوتا تغطية", "3 فجوات تغطية", "11 فجوة تغطية", "100 فجوة تغطية"},
		"closesPaths":  {"0 مسار", "مساراً واحداً", "مسارين", "3 مسارات", "11 مساراً", "100 مسار"},
	}
	for k, w := range want {
		if !slices.Equal(got["ar"][k], w) {
			t.Errorf("ar %s:\n got %q\nwant %q", k, got["ar"][k], w)
		}
	}
	if w := []string{"0 changes", "1 change", "2 changes", "3 changes", "11 changes", "100 changes"}; !slices.Equal(got["en"]["changesN"], w) {
		t.Errorf("en changesN:\n got %q\nwant %q", got["en"]["changesN"], w)
	}
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
