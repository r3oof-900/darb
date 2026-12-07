package app

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/r3oof-900/darb/internal/export"
	"github.com/r3oof-900/darb/internal/rules"
)

// firstPathFix: the remediation of the first path finding of a variant.
func firstPathFix(t *testing.T, variant string) *Remediation {
	t.Helper()
	in, l, a := scanFixture(t, variant, nil)
	for i := range a.Findings {
		if a.Findings[i].Kind != rules.KindPath {
			continue
		}
		r, err := Remediate(t.Context(), in, l, a, a.Findings[i].Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	t.Fatalf("%s has no path finding", variant)
	return nil
}

func snapshotSource() *export.Source {
	return &export.Source{Label: "snapshot", Collected: time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC), Profile: "audit"}
}

// 8.6b: a snapshot fix verified on both levels exports a script that
// checks the user's inline policy against the document darb read, then
// puts the new one. The fix revokes the explicit grant (fix_kind
// "revoke"): it is exported only with the revoke tick.
func TestExportInlinePolicyOfASnapshot(t *testing.T) {
	t.Parallel()
	r := firstPathFix(t, "32_tag_value_classes/vulnerable")
	in, err := ExportInput(r, 0, snapshotSource(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, rerr := export.Build(in); !errors.Is(rerr, export.ErrRevoke) {
		t.Fatalf("no tick: %v, want ErrRevoke", rerr)
	}
	in.AllowRevoke = true
	if len(in.Fix.Policies) != 1 || len(in.Fix.TODO) != 0 {
		t.Fatalf("policies %+v, TODO %q", in.Fix.Policies, in.Fix.TODO)
	}
	p := in.Fix.Policies[0]
	if p.OwnerKind != "user" || p.OwnerName != "reports" || p.Name != "inline" || p.Account != "111122223333" {
		t.Errorf("policy of %s %q, %q in %q", p.OwnerKind, p.OwnerName, p.Name, p.Account)
	}
	if p.Before == "" || p.After == "" || p.Before == p.After {
		t.Errorf("before %q, after %q", p.Before, p.After)
	}
	files, err := export.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	var script string
	for _, f := range files {
		paths = append(paths, f.Path)
		if f.Path == "aws.sh" {
			script = string(f.Data)
		}
	}
	if want := "plan.md aws.sh before/01-user-reports-inline.json policies/01-user-reports-inline.json"; strings.Join(paths, " ") != want {
		t.Errorf("files %q, want %q", paths, want)
	}
	for _, want := range []string{
		"darb_check 'before/01-user-reports-inline.json' aws iam get-user-policy --profile=\"$PROFILE\" --user-name='reports' --policy-name='inline'",
		"aws iam put-user-policy --profile=\"$PROFILE\" --user-name='reports' --policy-name='inline' --policy-document='file://policies/01-user-reports-inline.json'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("aws.sh lacks %s:\n%s", want, script)
		}
	}
}

// A fix that deletes inline policies needs the revoke tick; with it, the
// script deletes exactly those.
func TestExportDeleteNeedsTheTick(t *testing.T) {
	t.Parallel()
	r := firstPathFix(t, "29_credential_leak/tie_nine")
	in, err := ExportInput(r, 0, snapshotSource(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, rerr := export.Build(in); !errors.Is(rerr, export.ErrRevoke) {
		t.Fatalf("no tick: %v, want ErrRevoke", rerr)
	}
	in.AllowRevoke = true
	files, err := export.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == "aws.sh" {
			if n, want := strings.Count(string(f.Data), "\naws iam delete-user-policy "), len(in.Fix.Policies); n != want || n == 0 {
				t.Errorf("aws.sh deletes %d policies, want %d", n, want)
			}
		}
	}
}

func TestExportNoSuchFix(t *testing.T) {
	t.Parallel()
	r := firstPathFix(t, "32_tag_value_classes/vulnerable")
	for _, i := range []int{-1, 1 + len(r.Others)} {
		if _, err := ExportInput(r, i, snapshotSource(), false); !errors.Is(err, ErrNoSuchFix) {
			t.Errorf("fix %d: %v, want ErrNoSuchFix", i, err)
		}
	}
}

// A fix of input files (Terraform here) is no script: plan.md says that
// darb remediate --write applies it.
func TestExportOfInputFilesIsPlanOnly(t *testing.T) {
	t.Parallel()
	r := firstPathFix(t, "01_classic/vulnerable")
	if r.Patch == nil || len(r.Patch.Files) == 0 {
		t.Skip("the fix of 01_classic changes no input file")
	}
	in, err := ExportInput(r, 0, snapshotSource(), false)
	if err != nil {
		t.Fatal(err)
	}
	in.AllowRevoke = true
	files, err := export.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || !strings.Contains(string(files[0].Data), "darb remediate --write applies it") {
		t.Errorf("want plan.md only, naming darb remediate --write: %d files", len(files))
	}
}
