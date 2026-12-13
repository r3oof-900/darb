package posture

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/iampolicy"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

// whereOf runs DARB-POST-001 on one role and its trust and returns the
// finding's Where (failing unless there is exactly one finding).
func whereOf(t *testing.T, role *model.Principal, trust string, srcs []model.StatementSource, sas ...*model.ServiceAccount) (*rules.Finding, *rules.Where) {
	t.Helper()
	d, err := iampolicy.Parse([]byte(trust), &iampolicy.Options{ID: "trust", Kind: model.PolicyResource, StatementSources: srcs})
	if err != nil {
		t.Fatal(err)
	}
	cluster := &model.Cluster{Name: "prod", OIDCIssuer: "https://oidc.example/id/X"}
	for _, sa := range sas {
		sa.Cluster = cluster.Key()
	}
	inv := &model.Inventory{
		Principals: []*model.Principal{role}, ServiceAccounts: sas,
		Trusts:   []*model.TrustRelationship{model.NewTrustRelationship(role.ID(), d)},
		Clusters: []*model.Cluster{cluster},
	}
	fs := run(t, IRSATrustAnySA, &rules.Input{Inventory: inv, Partition: "aws"})
	if len(fs) != 1 || fs[0].Where == nil {
		t.Fatalf("findings %+v", fs)
	}
	return &fs[0], fs[0].Where
}

// marked: the lines of js that highlight marks.
func marked(js string, highlight []int) []string {
	lines := strings.Split(js, "\n")
	var out []string
	for _, n := range highlight {
		out = append(out, lines[n-1])
	}
	return out
}

const federated = `"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/oidc.example/id/X"},"Action":"sts:AssumeRoleWithWebIdentity"`

// A role read from an account: the statement that let the probe in (the
// second, by its Sid), its :sub line marked, the Console page and a
// read-only command, and the change evaluated again: the probe refused,
// the annotated service account kept. The evidence is as before.
func TestWhereLiveWildcard(t *testing.T) {
	src := model.APILocation("arn:aws:iam::111122223333:role/team/r", "iam:GetAccountAuthorizationDetails")
	role := model.NewPrincipal(model.KindIAMRole, "arn:aws:iam::111122223333:role/team/r", "111122223333", &src)
	trust := `{"Version":"2012-10-17","Statement":[
		{"Sid":"Exact","Effect":"Allow",` + federated + `,"Condition":{"StringEquals":{"oidc.example/id/X:sub":"system:serviceaccount:payments:api"}}},
		{"Sid":"Any","Effect":"Allow",` + federated + `,"Condition":{"StringLike":{"oidc.example/id/X:sub":"system:serviceaccount:*:*"}}}]}`
	api := &model.ServiceAccount{Namespace: "payments", Name: "api", RoleARN: role.Identity(), Audience: "sts.amazonaws.com"}
	f, w := whereOf(t, role, trust, nil, api)
	if want := []string{"trust trust allows system:serviceaccount:darb-probe:darb-probe"}; !slices.Equal(f.Evidence, want) {
		t.Errorf("evidence %q, want %q", f.Evidence, want)
	}
	if w.Resource != role.Identity() || w.PolicyKind != rules.WhereTrust || w.Policy != "trust" || w.Probe != "system:serviceaccount:darb-probe:darb-probe" {
		t.Errorf("where %+v", w)
	}
	if want := []string{"IAM", "Roles", "r", "Trust relationships"}; !slices.Equal(w.Console, want) {
		t.Errorf("console %q", w.Console)
	}
	if want := []string{"aws", "iam", "get-role", "--role-name", "r", "--query", "Role.AssumeRolePolicyDocument"}; !slices.Equal(w.Read, want) {
		t.Errorf("read %q", w.Read)
	}
	if len(w.Statements) != 1 {
		t.Fatalf("statements %+v", w.Statements)
	}
	s := w.Statements[0]
	if s.Index != 1 || s.Of != 2 || s.Sid != "Any" || !s.Location.IsZero() || s.Missing != "" || s.HCL != nil || !slices.Equal(s.Admits, []string{"system:serviceaccount:*:*"}) {
		t.Errorf("statement %+v", s)
	}
	if m := marked(s.JSON, s.Highlight); len(m) != 1 || !strings.Contains(m[0], `"oidc.example/id/X:sub": "system:serviceaccount:*:*"`) {
		t.Errorf("marked %q in\n%s", m, s.JSON)
	}
	if m := marked(s.After, s.AfterHighlight); len(m) != 1 || !strings.Contains(m[0], `"oidc.example/id/X:sub": "system:serviceaccount:payments:api"`) {
		t.Errorf("after marked %q in\n%s", m, s.After)
	}
	for _, js := range []string{s.JSON, s.After} {
		var v map[string]any
		if err := json.Unmarshal([]byte(js), &v); err != nil || v["Sid"] != "Any" {
			t.Errorf("not the statement as JSON (%v): %s", err, js)
		}
	}
	if strings.Contains(s.After, "*") || strings.Contains(s.After, "StringLike") {
		t.Errorf("after keeps the pattern:\n%s", s.After)
	}
	if !slices.Equal(w.Keeps, []string{"system:serviceaccount:payments:api"}) || w.Placeholder || !w.Verified {
		t.Errorf("change: keeps %q placeholder %v verified %v", w.Keeps, w.Placeholder, w.Verified)
	}
}

// A trust with only an :aud condition, from a file: the :sub condition it
// lacks, where the statement is written, no Console page or command, and
// with no service account using the role, a change that names
// placeholders (the probe refused all the same).
func TestWhereFileAudOnly(t *testing.T) {
	src := model.FileLocation("terraform/role.tf", 1, 4, "aws_iam_role.r")
	role := model.NewPrincipal(model.KindIAMRole, "arn:aws:iam::111122223333:role/r", "111122223333", &src)
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` + federated + `,"Condition":{"StringEquals":{"oidc.example/id/X:aud":"sts.amazonaws.com"}}}]}`
	stmt := model.FileLocation("terraform/trust.tf", 2, 18, "data.aws_iam_policy_document.t")
	aud := model.ConditionSource{
		Test: "StringEquals", Variable: "oidc.example/id/X:aud", VariableText: "\"${local.oidc_host}:aud\"",
		Location: model.FileLocation("terraform/trust.tf", 8, 12, "data.aws_iam_policy_document.t"),
	}
	_, w := whereOf(t, role, trust, []model.StatementSource{{Location: stmt, Conditions: []model.ConditionSource{aud}}})
	if len(w.Console) != 0 || len(w.Read) != 0 {
		t.Errorf("console %q read %q for a file", w.Console, w.Read)
	}
	if len(w.Statements) != 1 {
		t.Fatalf("statements %+v", w.Statements)
	}
	s := w.Statements[0]
	if s.Index != 0 || s.Of != 1 || s.Sid != "" || s.Missing != "oidc.example/id/X:sub" || len(s.Highlight) != 0 || len(s.Admits) != 0 || s.Location != stmt {
		t.Errorf("statement %+v", s)
	}
	if !strings.Contains(s.After, `"oidc.example/id/X:sub": "`+placeholderSubject+`"`) || !strings.Contains(s.After, `"oidc.example/id/X:aud": "sts.amazonaws.com"`) {
		t.Errorf("after:\n%s", s.After)
	}
	// Added to the statement block, the variable the :aud block's as written.
	want := "condition {\n  test     = \"StringEquals\"\n  variable = \"${local.oidc_host}:sub\"\n  values   = [\"" + placeholderSubject + "\"]\n}"
	if h := s.HCL; h == nil || h.Replace || h.Location != stmt || h.Text != want {
		t.Errorf("hcl %+v, want text\n%s", h, want)
	}
	if len(w.Keeps) != 0 || !w.Placeholder || !w.Verified {
		t.Errorf("change: keeps %q placeholder %v verified %v", w.Keeps, w.Placeholder, w.Verified)
	}
}

func TestRoleName(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:iam::111122223333:role/r":           "r",
		"arn:aws:iam::111122223333:role/a/b/c":       "c",
		"arn:aws-cn:iam::111122223333:role/x":        "x",
		"arn:aws:iam::111122223333:user/not-a-role":  "",
		"arn:aws:s3:::bucket/role/not-an-iam-role-x": "",
	} {
		if got := roleName(arn); got != want {
			t.Errorf("roleName(%q) = %q, want %q", arn, got, want)
		}
	}
}

// A wildcard :sub in a condition block: the block is replaced, its
// variable kept as written; with no condition block, or the variable not
// known as written (a plan), no HCL.
func TestWhereHCLReplace(t *testing.T) {
	src := model.FileLocation("terraform/role.tf", 1, 4, "aws_iam_role.r")
	role := model.NewPrincipal(model.KindIAMRole, "arn:aws:iam::111122223333:role/r", "111122223333", &src)
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` + federated + `,"Condition":{"StringLike":{"oidc.example/id/X:sub":"system:serviceaccount:*:*"}}}]}`
	stmt := model.FileLocation("terraform/trust.tf", 2, 18, "data.aws_iam_policy_document.t")
	block := model.FileLocation("terraform/trust.tf", 8, 12, "data.aws_iam_policy_document.t")
	api := &model.ServiceAccount{Namespace: "payments", Name: "api", RoleARN: role.Identity(), Audience: "sts.amazonaws.com"}
	for name, c := range map[string]struct {
		conds []model.ConditionSource
		want  string
	}{
		"as written": {
			[]model.ConditionSource{{Test: "StringLike", Variable: "oidc.example/id/X:sub", VariableText: "\"${local.host}:sub\"", Location: block}},
			"condition {\n  test     = \"StringEquals\"\n  variable = \"${local.host}:sub\"\n  values   = [\"system:serviceaccount:payments:api\"]\n}",
		},
		"not written":   {[]model.ConditionSource{{Test: "StringLike", Variable: "oidc.example/id/X:sub", Location: block}}, ""},
		"no blocks":     {nil, ""},
		"another block": {[]model.ConditionSource{{Test: "StringEquals", Variable: "oidc.example/id/X:sub", VariableText: "\"x:sub\"", Location: block}}, ""},
	} {
		_, w := whereOf(t, role, trust, []model.StatementSource{{Location: stmt, Conditions: c.conds}}, &model.ServiceAccount{Namespace: api.Namespace, Name: api.Name, RoleARN: api.RoleARN, Audience: api.Audience})
		h := w.Statements[0].HCL
		switch {
		case c.want == "" && h != nil:
			t.Errorf("%s: hcl %+v, want none", name, h)
		case c.want != "" && (h == nil || !h.Replace || h.Location != block || h.Text != c.want):
			t.Errorf("%s: hcl %+v, want\n%s", name, h, c.want)
		}
	}
}
