package rules

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/r3oof-900/darb/internal/model"
)

// stmtDoc is a statement in IAM JSON, its elements in the usual order.
type stmtDoc struct {
	Sid          string                    `json:"Sid,omitempty"`
	Effect       string                    `json:"Effect"`
	Principal    any                       `json:"Principal,omitempty"`
	NotPrincipal any                       `json:"NotPrincipal,omitempty"`
	Action       any                       `json:"Action,omitempty"`
	NotAction    any                       `json:"NotAction,omitempty"`
	Resource     any                       `json:"Resource,omitempty"`
	NotResource  any                       `json:"NotResource,omitempty"`
	Condition    map[string]map[string]any `json:"Condition,omitempty"`
}

// StatementJSON renders a statement as indented IAM JSON: a single value
// as a string, more as a list.
func StatementJSON(s *model.StatementInput) string {
	d := stmtDoc{
		Sid: s.Sid, Effect: s.Effect.String(), Principal: principalJSON(s.Principal), NotPrincipal: principalJSON(s.NotPrincipal),
		Action: one(s.Action), NotAction: one(s.NotAction), Resource: one(s.Resource), NotResource: one(s.NotResource),
	}
	for i := range s.Conditions {
		c := &s.Conditions[i]
		if d.Condition == nil {
			d.Condition = map[string]map[string]any{}
		}
		if d.Condition[c.Operator()] == nil {
			d.Condition[c.Operator()] = map[string]any{}
		}
		vals := c.Values()
		if prev, ok := d.Condition[c.Operator()][c.Key()]; ok {
			vals = append(values(prev), vals...)
		}
		d.Condition[c.Operator()][c.Key()] = one(vals)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(d) // strings, maps and slices only
	return strings.TrimSuffix(b.String(), "\n")
}

func principalJSON(p *model.PrincipalSpec) any {
	if p == nil {
		return nil
	}
	if p.Wildcard() {
		return "*"
	}
	byType := map[string][]string{}
	for _, r := range p.Refs() {
		byType[string(r.Type)] = append(byType[string(r.Type)], r.Value)
	}
	out := make(map[string]any, len(byType))
	for k, v := range byType {
		out[k] = one(v)
	}
	return out
}

func one(vs []string) any {
	switch len(vs) {
	case 0:
		return nil
	case 1:
		return vs[0]
	}
	return vs
}

func values(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	}
	return nil
}

// Highlight returns the lines of js (from 1) that hold key, with the lines of
// its list of values.
func Highlight(js, key string) []int {
	q, _ := json.Marshal(key)
	head := string(q) + ":"
	var out []int
	inList := false
	for i, line := range strings.Split(js, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case inList:
			out = append(out, i+1)
			inList = !strings.HasPrefix(t, "]")
		case strings.HasPrefix(t, head):
			out = append(out, i+1)
			inList = strings.HasSuffix(t, "[")
		}
	}
	return out
}
