package managedpolicies

import (
	"strings"
	"testing"
)

func TestSnapshot(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if s.SnapshotDate == "" || s.Source == "" || s.Partition != "aws" || s.PolicyCount != len(s.Policies) {
		t.Error("the snapshot must say when, where from, which partition and how many")
	}
	p, ok := s.Lookup("arn:aws:iam::aws:policy/AdministratorAccess")
	if !ok || p.Version != "v1" || !strings.Contains(string(p.Document), `"Action":"*"`) {
		t.Fatalf("AdministratorAccess: %+v", p)
	}
	if _, ok := s.Lookup("arn:aws:iam::aws:policy/NotInSnapshot"); ok {
		t.Error("unknown policies are not guessed")
	}
	// The policy scenario 19's unknown_managed_policy variant and the fake
	// AWS account attach to stand for one AWS published after the snapshot
	// must stay absent from it; ReadOnlyAccess, used before, is in it.
	if _, ok := s.Lookup("arn:aws:iam::aws:policy/DarbExampleNotInSnapshot"); ok {
		t.Error("DarbExampleNotInSnapshot must not be in the snapshot")
	}
	if _, ok := s.Lookup("arn:aws:iam::aws:policy/ReadOnlyAccess"); !ok || s.PolicyCount < 1000 {
		t.Errorf("the refreshed snapshot: %d policies", s.PolicyCount)
	}
	for arn, want := range map[string]bool{
		"arn:aws:iam::aws:policy/ReadOnlyAccess": true,
		"arn:aws-cn:iam::aws:policy/x":           true,
		"arn:aws:iam::111122223333:policy/mine":  false,
		"arn:aws:iam::aws:policy/":               false,
	} {
		if IsAWSManaged(arn) != want {
			t.Errorf("IsAWSManaged(%q) = %v", arn, !want)
		}
	}
}

// Every scan shares one decoded snapshot (issue 45: decoding it took a
// fifth of each scan of a small input).
func TestLoadDecodesOnce(t *testing.T) {
	a, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("Load decoded the snapshot again")
	}
}
