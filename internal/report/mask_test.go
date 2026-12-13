package report

import (
	"strings"
	"testing"

	"github.com/r3oof-900/darb/pkg/schema"
)

func TestMaskAccountIDs(t *testing.T) {
	for in, want := range map[string]string{
		"arn:aws:iam::111122223333:role/app":                           "arn:aws:iam::XXXX…3333:role/app",
		"k8s:arn:aws:eks:us-east-1:111122223333:cluster/prod/ci/Pod/x": "k8s:arn:aws:eks:us-east-1:XXXX…3333:cluster/prod/ci/Pod/x",
		"111122223333":                                           "XXXX…3333",
		"accounts 111122223333, 444455556666.":                   "accounts XXXX…3333, XXXX…6666.",
		"111122223333:444455556666":                              "XXXX…3333:XXXX…6666",
		`"Principal": {"AWS": "arn:aws:iam::123456789012:root"}`: `"Principal": {"AWS": "arn:aws:iam::XXXX…9012:root"}`,
		// not an account ID: other lengths, inside a hash or a word
		"0.2.1-0.20261212205637-cb7feb89b234":  "0.2.1-0.20261212205637-cb7feb89b234",
		"12345678901":                          "12345678901",
		"1234567890123":                        "1234567890123",
		"ab111122223333":                       "ab111122223333",
		"111122223333cd":                       "111122223333cd",
		"b9104672bc36ec994511112222333344e5f8": "b9104672bc36ec994511112222333344e5f8",
		"":                                     "",
	} {
		if got := MaskAccountIDs(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Every text of the report is masked, map keys and nested lists too, and
// the report given is not changed.
func TestMaskedAccountsCoversEveryText(t *testing.T) {
	const id = "111122223333"
	r := &schema.Report{
		Schema:   schema.Version,
		Findings: []schema.Finding{{Rule: "DARB-PATH-001", Title: "t", Entry: "arn:aws:iam::" + id + ":role/a", Jewel: "arn:aws:s3:::b", Path: []string{"CAN_ASSUME arn:aws:iam::" + id + ":role/b"}, Evidence: []string{"account " + id}, Fingerprint: "f"}},
		Summary:  schema.Summary{BySeverity: map[string]int{"high": 1}},
		Coverage: schema.Coverage{Notes: []schema.Note{{Kind: "k", Detail: "in account " + id}}},
	}
	m, err := MaskedAccounts(r)
	if err != nil {
		t.Fatal(err)
	}
	if r.Findings[0].Entry != "arn:aws:iam::"+id+":role/a" {
		t.Error("the report given was changed")
	}
	all := strings.Join(append(append([]string{m.Findings[0].Entry, m.Coverage.Notes[0].Detail}, m.Findings[0].Path...), m.Findings[0].Evidence...), "\n")
	if strings.Contains(all, id) || strings.Count(all, "XXXX…3333") != 4 {
		t.Errorf("not every text masked:\n%s", all)
	}
	if m.Summary.BySeverity["high"] != 1 || m.Findings[0].Fingerprint != "f" {
		t.Error("the copy lost data")
	}
}
