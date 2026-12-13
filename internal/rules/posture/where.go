package posture

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/access"
	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

// placeholderSubject is the :sub value a change names when no service
// account of the input uses the role: the reader puts theirs in.
const placeholderSubject = "system:serviceaccount:NAMESPACE:SERVICE_ACCOUNT"

// trustWhere: where DARB-POST-001's problem is written: the trust's
// statements that allowed the probe, the :sub condition that let it in (or
// the one they lack), and the change that refuses it, evaluated again.
// Everything comes from the inputs and the evaluator; a line is given only
// when the files say it.
func trustWhere(in *rules.Input, t *model.TrustRelationship, role *model.Principal, p *probe) *rules.Where {
	doc := t.Policy()
	stmts := doc.Statements()
	w := &rules.Where{Resource: role.Identity(), PolicyKind: rules.WhereTrust, Policy: doc.ID(), Probe: p.sa.SubjectString()}
	if src := role.Source(); src.File() == "" && src.ARN() != "" {
		if name := roleName(role.Identity()); name != "" {
			w.Console = []string{"IAM", "Roles", name, "Trust relationships"}
			w.Read = []string{"aws", "iam", "get-role", "--role-name", name, "--query", "Role.AssumeRolePolicyDocument"}
		}
	}
	w.Keeps = keepers(in, t, role)
	w.Placeholder = len(w.Keeps) == 0
	subjects := w.Keeps
	if w.Placeholder {
		subjects = []string{placeholderSubject}
	}
	changed := make([]*model.StatementInput, len(stmts))
	for i, s := range stmts {
		changed[i] = s.Input()
	}
	fixable := true
	seen := map[int]bool{}
	for i := range p.decision.Contributing {
		ref := &p.decision.Contributing[i]
		if ref.PolicyID != doc.ID() || ref.Effect != model.EffectAllow || ref.Index < 0 || ref.Index >= len(stmts) || seen[ref.Index] {
			continue
		}
		seen[ref.Index] = true
		ws, after := whereStatement(doc, stmts[ref.Index], p.cluster, subjects)
		if after == nil {
			fixable = false
		} else {
			changed[ref.Index] = after
		}
		w.Statements = append(w.Statements, ws)
	}
	if fixable && len(w.Statements) > 0 {
		w.Verified = refusesProbe(in, role, doc, changed, w.Keeps)
	}
	return w
}

// whereStatement: one statement that allowed the probe, as JSON with the
// lines that cause it, and the statement with its :sub condition made
// exact (nil when darb cannot tell which condition to change).
func whereStatement(doc *model.PolicyDocument, s *model.Statement, c *model.Cluster, subjects []string) (rules.WhereStatement, *model.StatementInput) {
	before := s.Input()
	ws := rules.WhereStatement{Index: s.Index(), Of: len(doc.Statements()), Sid: s.Sid(), JSON: statementJSON(before)}
	if l, ok := doc.StatementSource(s.Index()); ok {
		ws.Location = l
	}
	causes, key, hasSub := subConditions(before.Conditions, c)
	switch {
	case len(causes) > 0:
		ws.Highlight = highlight(ws.JSON, key)
	case !hasSub:
		ws.Missing = key
	default:
		return ws, nil
	}
	after := s.Input()
	after.Conditions = nil
	for i, cond := range before.Conditions {
		if !slices.Contains(causes, i) {
			after.Conditions = append(after.Conditions, cond)
		}
	}
	after.Conditions = append(after.Conditions, model.NewCondition("StringEquals", key, subjects))
	ws.After = statementJSON(after)
	ws.AfterHighlight = highlight(ws.After, key)
	return ws, after
}

// subConditions: the conditions on the issuer's :sub key whose value is a
// pattern (they let a service account the trust was not written for in),
// the :sub key (the one written, else the :aud key's, else the cluster
// issuer's), and whether any condition names :sub at all.
func subConditions(conds []model.Condition, c *model.Cluster) (causes []int, key string, hasSub bool) {
	audKey := ""
	for i := range conds {
		k := conds[i].Key()
		low := strings.ToLower(k)
		switch {
		case strings.HasSuffix(low, ":sub"):
			hasSub = true
			if key == "" {
				key = k
			}
			if slices.ContainsFunc(conds[i].Values(), func(v string) bool { return strings.ContainsAny(v, "*?") }) {
				causes = append(causes, i)
				key = k
			}
		case strings.HasSuffix(low, ":aud") && audKey == "":
			audKey = k
		}
	}
	switch {
	case key != "":
	case audKey != "":
		key = audKey[:len(audKey)-len(":aud")] + ":sub"
	default:
		key = strings.TrimSuffix(strings.TrimPrefix(c.OIDCIssuer, "https://"), "/") + ":sub"
	}
	return causes, key, hasSub
}

// keepers: the subjects of the input's service accounts annotated with the
// role that the trust allows today, sorted: the change keeps them.
func keepers(in *rules.Input, t *model.TrustRelationship, role *model.Principal) []string {
	var out []string
	for _, sa := range in.Inventory.ServiceAccounts {
		if sa.RoleARN != role.Identity() {
			continue
		}
		for _, c := range in.Inventory.Clusters {
			if c.Key() != sa.Cluster || c.OIDCIssuer == "" {
				continue
			}
			req := access.IRSARequest(sa, c, role.Identity(), role.Account(), in.Partition)
			if d := eval.Evaluate(req, access.TrustPolicySet(t.Policy())); d.Verdict == eval.Allow && !slices.Contains(out, sa.SubjectString()) {
				out = append(out, sa.SubjectString())
			}
		}
	}
	slices.Sort(out)
	return out
}

// refusesProbe evaluates the changed trust: the probe is refused in every
// namespace, and every one of keeps still allowed.
func refusesProbe(in *rules.Input, role *model.Principal, doc *model.PolicyDocument, changed []*model.StatementInput, keeps []string) bool {
	nd, err := model.NewPolicyDocument(&model.PolicyInput{ID: doc.ID(), Kind: doc.Kind(), Version: doc.Version(), Source: *doc.Source(), Statements: changed})
	if err != nil {
		return false
	}
	ps := access.TrustPolicySet(nd)
	if probeAllowedBy(in, role, ps) != nil {
		return false
	}
	allowed := 0
	for _, sa := range in.Inventory.ServiceAccounts {
		if sa.RoleARN != role.Identity() || !slices.Contains(keeps, sa.SubjectString()) {
			continue
		}
		for _, c := range in.Inventory.Clusters {
			if c.Key() == sa.Cluster && c.OIDCIssuer != "" {
				if eval.Evaluate(access.IRSARequest(sa, c, role.Identity(), role.Account(), in.Partition), ps).Verdict != eval.Allow {
					return false
				}
				allowed++
			}
		}
	}
	return allowed >= len(keeps)
}

// roleName: the role's name, the last segment of its ARN's path.
func roleName(arn string) string {
	i := strings.Index(arn, ":role/")
	if i < 0 {
		return ""
	}
	rest := arn[i+len(":role/"):]
	return rest[strings.LastIndex(rest, "/")+1:]
}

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

// statementJSON renders a statement as indented IAM JSON: a single value
// as a string, more as a list.
func statementJSON(s *model.StatementInput) string {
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

// highlight: the lines of js (from 1) that hold key, with the lines of
// its list of values.
func highlight(js, key string) []int {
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
