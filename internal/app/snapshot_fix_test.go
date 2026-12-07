package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/collect/awslive/awsfake"
	"github.com/r3oof-900/darb/internal/rules"
)

// 8.6a: a fix of a snapshot names the right API for whom the policy is
// on. A user's inline policy is put with put-user-policy (it was given
// put-role-policy, and its rescan found no role to patch, so the fix was
// never verified); a resource policy is said to be one (it was called "a
// managed policy of the account"). The expected texts were written before
// the fix.

// snapshotPolicies: every policy and TODO of every fix of the path
// findings of a variant, by policy ID, and whether the first fix of each
// finding is accepted.
func snapshotPolicies(t *testing.T, variant string) (notes map[string]string, todos []string, accepted []bool) {
	t.Helper()
	in, l, a := scanFixture(t, variant, nil)
	notes = map[string]string{}
	for i := range a.Findings {
		f := &a.Findings[i]
		if f.Kind != rules.KindPath {
			continue
		}
		r, err := Remediate(t.Context(), in, l, a, f.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		accepted = append(accepted, r.Accepted())
		for _, x := range append([]*Remediation{r}, r.Others...) {
			if x.Patch == nil {
				continue
			}
			for i := range x.Patch.Policies {
				p := &x.Patch.Policies[i]
				notes[p.ID] = p.Note
			}
			todos = append(todos, x.Patch.TODO...)
		}
	}
	return notes, todos, accepted
}

func TestSnapshotUserInlinePolicyFix(t *testing.T) {
	t.Parallel()
	notes, todos, accepted := snapshotPolicies(t, "32_tag_value_classes/vulnerable")
	const id = "arn:aws:iam::111122223333:user/reports#inline/inline"
	if want := "apply with aws iam put-user-policy --user-name reports --policy-name inline --policy-document file://policy.json"; notes[id] != want {
		t.Errorf("%s:\n got %q\nwant %q", id, notes[id], want)
	}
	if len(todos) != 0 {
		t.Errorf("a user's inline policy is in the snapshot: no TODO, got %q", todos)
	}
	if len(accepted) == 0 || !accepted[0] {
		t.Errorf("the fix must be verified on both levels: %v", accepted)
	}
}

func TestSnapshotUserInlinePolicyDeleted(t *testing.T) {
	t.Parallel()
	notes, todos, accepted := snapshotPolicies(t, "29_credential_leak/tie_nine")
	for _, u := range []string{"r1", "r2", "r3"} {
		id := "arn:aws:iam::111122223333:user/" + u + "#inline/inline"
		want := "no statement remains: delete the inline policy (aws iam delete-user-policy --user-name " + u + " --policy-name inline)"
		if notes[id] != want {
			t.Errorf("%s:\n got %q\nwant %q", id, notes[id], want)
		}
	}
	if len(todos) != 0 {
		t.Errorf("no TODO expected, got %q", todos)
	}
	for i, ok := range accepted {
		if !ok {
			t.Errorf("finding %d: the fix must be verified on both levels", i)
		}
	}
}

func TestSnapshotResourcePolicyIsNamed(t *testing.T) {
	t.Parallel()
	for variant, want := range map[string]string{
		"38_prefix_grant/kms_nested":      "the key policy of KMS key arn:aws:kms:us-east-1:111122223333:key/38383838-3838-3838-3838-383838383838: replace it with aws kms put-key-policy (by hand: add the statement ",
		"29_credential_leak/rewrite_both": "the key policy of KMS key arn:aws:kms:us-east-1:111122223333:key/29292929-2929-2929-2929-292929292929: replace it with aws kms put-key-policy (by hand: add the statement ",
		// A customer managed policy was named right: unchanged.
		"38_prefix_grant/prefix_read": "arn:aws:iam::111122223333:policy/analyst-read is a managed policy of the account: create a new policy version by hand (by hand: remove ",
	} {
		_, todos, _ := snapshotPolicies(t, variant)
		if len(todos) != 1 || !strings.HasPrefix(todos[0], want) {
			t.Errorf("%s:\n got %q\nwant one TODO starting %q", variant, todos, want)
		}
	}
}

// On live data (darb serve's live scans, scan --live-aws --fixes) level 2
// does not run: there are no files to patch, and rescanning would collect
// the account again, unchanged (it did before 8.6a). The fix is verified
// in darb's model only, and remediating calls nothing. The scan is a
// snapshot's, marked live here so that it has a path to fix.
func TestLiveFixIsVerifiedInTheModelOnly(t *testing.T) {
	t.Parallel()
	in, l, a := scanFixture(t, "19_secrets_manager/vulnerable", nil)
	fake := &awsfake.Factory{}
	in.AWSLive = &AWSLive{Factory: fake, Regions: []string{"us-east-1"}}
	n := 0
	for i := range a.Findings {
		if a.Findings[i].Kind != rules.KindPath {
			continue
		}
		r, err := Remediate(t.Context(), in, l, a, a.Findings[i].Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Memory.OK || r.Files.OK || !slices.Equal(r.Files.Reasons, []string{NoteLiveNotRescanned}) {
			t.Errorf("verified in the model only: memory %v, files %v %v", r.Memory.OK, r.Files.OK, r.Files.Reasons)
		}
		n++
	}
	if n == 0 {
		t.Fatal("no path finding: the test checks nothing")
	}
	if calls := fake.Calls(); len(calls) != 0 {
		t.Errorf("remediating called the account: %v", calls)
	}
}
