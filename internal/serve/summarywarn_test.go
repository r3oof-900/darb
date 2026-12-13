package serve

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// sendSummaryAll: the warning's forms in strings10.js, English then Arabic.
var sendSummaryAll = regexp.MustCompile(`(?s)sendSummaryAll: \{(.*?)\n {4}\},`)

// The send dialog of an AI summary says first that it sends every
// finding's evidence, misconfigurations too (the server sends them all:
// llmPreview), in both languages and every Arabic plural form.
func TestAISummarySaysItSendsEveryFinding(t *testing.T) {
	js, err := os.ReadFile("web/js/llm.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `kind === "summary"`) || !strings.Contains(string(js), `t("sendSummaryAll", { n: all })`) {
		t.Error("llm.js: the summary's send dialog does not show sendSummaryAll")
	}
	src, err := os.ReadFile("web/js/strings10.js")
	if err != nil {
		t.Fatal(err)
	}
	forms := sendSummaryAll.FindAllStringSubmatch(string(src), -1)
	if len(forms) != 2 {
		t.Fatalf("%d sendSummaryAll texts in strings10.js, want English and Arabic", len(forms))
	}
	if !strings.Contains(forms[0][1], "misconfigurations") {
		t.Errorf("English: misconfigurations are not named: %s", forms[0][1])
	}
	for _, cat := range []string{"zero", "one", "two", "few", "many", "other"} {
		if !strings.Contains(forms[1][1], cat+": ") {
			t.Errorf("Arabic: no %s form", cat)
		}
	}
	if !strings.Contains(forms[1][1], "مشكلات الإعداد") {
		t.Errorf("Arabic: misconfigurations are not named: %s", forms[1][1])
	}
}
