package llm

import (
	"errors"
	"testing"
)

func TestParseAnswer(t *testing.T) {
	good := []struct {
		in   string
		want Explanation
	}{
		{`{"summary":"s","attack":"a","fix":"f"}`, Explanation{Summary: "s", Attack: "a", Fix: "f"}},
		{" ```json\n{\"summary\":\"s\",\"attack\":\"\",\"fix\":\"\"}\n``` ", Explanation{Summary: "s"}},
		{"```{\"summary\":\"s\",\"attack\":\"\",\"fix\":\"\"}```", Explanation{Summary: "s"}},
	}
	for _, g := range good {
		got, err := ParseAnswer(g.in)
		if err != nil || got != g.want {
			t.Errorf("%q: %+v %v", g.in, got, err)
		}
	}
	for _, in := range []string{
		"", "fine", `{"summary":"s"}`, `{"summary":"s","attack":"a"}`,
		`{"summary":"s","attack":"a","fix":"f","ai_generated":true}`,
		`{"summary":1,"attack":"a","fix":"f"}`, `{"summary":null,"attack":"a","fix":"f"}`,
		`{"summary":"s","attack":"a","fix":"f"} {"x":1}`, `["s","a","f"]`,
	} {
		if _, err := ParseAnswer(in); !errors.Is(err, ErrNotTheSchema) {
			t.Errorf("%q accepted: %v", in, err)
		}
	}
}

func TestUserMessage(t *testing.T) {
	m, err := UserMessage(ExplainRequest{Kind: KindSummary, Findings: []Evidence{{Rule: "R"}}})
	if err != nil || m[:20] != "Write an executive s" {
		t.Fatalf("%q %v", m, err)
	}
}
