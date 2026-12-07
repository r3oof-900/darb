package app

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
)

// Item 21: the root's access key is the cut of its path (1). Its fix is a
// manual step: remediate generates no edit, only the CLI to run by hand,
// and the console prints it as a credential step with its own warning.
func TestCredentialCutIsManual(t *testing.T) {
	t.Parallel()
	in := scansFor(t, copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", "29_credential_leak", "root_key")))["normalized.golden.json"]
	l, err := Load(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Analyze(l, in.Config, DefaultFailOn)
	if err != nil {
		t.Fatal(err)
	}
	var fp string
	for i := range a.Findings {
		if a.Findings[i].Rule == "DARB-PATH-001" {
			fp = a.Findings[i].Fingerprint
		}
	}
	r, err := Remediate(t.Context(), in, l, a, fp)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Plan.Changes) != 1 {
		t.Fatalf("changes %+v", r.Plan.Changes)
	}
	c := r.Plan.Changes[0]
	if c.Side != graph.SideCredential || c.Cost != 1 || len(c.Edits) != 0 ||
		!strings.Contains(c.TODO, "aws iam update-access-key --access-key-id <the key> --status Inactive") || r.Accepted() {
		t.Fatalf("the key step is manual, never an edit or an accepted patch: %+v (accepted %t)", c, r.Accepted())
	}
	var out bytes.Buffer
	if err := Write(&out, "console", Report(a, in.Config, DefaultFailOn)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"credential side, deactivate the access keys (cost 1): the account root user: deactivate every active access key",
		"deactivating a key stops whatever uses it; check its last use first",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("console has no %q:\n%s", want, out.String())
		}
	}
}
