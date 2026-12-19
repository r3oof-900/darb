package catalog

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// pinned is the rule set (ID@version) of each catalog version. Changing a
// rule's ID set or a version without bumping Version, and adding the new
// set here, fails the test (DESIGN.md §8).
var pinned = map[string][]string{
	// 2.0.0: the rename to darb changed every rule ID (and fingerprint); the
	// rules and their versions are those of 1.2.1. Catalog versions 1.0.0 to
	// 1.2.1 used the former IDs; their sets are in the git history of this
	// file.
	"2.0.0": {
		"DARB-PATH-001@1.0.0", "DARB-PATH-002@1.0.0", "DARB-PATH-003@1.0.0",
		"DARB-POST-001@1.0.1", "DARB-POST-002@1.0.0", "DARB-POST-003@1.0.0", "DARB-POST-004@1.0.0",
		"DARB-POST-005@1.0.0", "DARB-POST-006@1.0.0", "DARB-POST-007@1.0.0", "DARB-POST-008@1.1.0",
	},
	// 2.1.0 (after v0.1.0-rc.1): the path rules also reach data stores no
	// rule classifies (classification unclassified); fingerprints are
	// unchanged, so the rules' minor versions move.
	"2.1.0": {
		"DARB-PATH-001@1.1.0", "DARB-PATH-002@1.1.0", "DARB-PATH-003@1.1.0",
		"DARB-POST-001@1.0.1", "DARB-POST-002@1.0.0", "DARB-POST-003@1.0.0", "DARB-POST-004@1.0.0",
		"DARB-POST-005@1.0.0", "DARB-POST-006@1.0.0", "DARB-POST-007@1.0.0", "DARB-POST-008@1.1.0",
	},
	// 2.2.0 (item 4, after v0.1.0-rc.1): DARB-POST-009, the root user has
	// an active access key.
	"2.2.0": {
		"DARB-PATH-001@1.1.0", "DARB-PATH-002@1.1.0", "DARB-PATH-003@1.1.0",
		"DARB-POST-001@1.0.1", "DARB-POST-002@1.0.0", "DARB-POST-003@1.0.0", "DARB-POST-004@1.0.0",
		"DARB-POST-005@1.0.0", "DARB-POST-006@1.0.0", "DARB-POST-007@1.0.0", "DARB-POST-008@1.1.0", "DARB-POST-009@1.0.0",
	},
	// 2.3.0 (item 12): DARB-POST-010, the account's S3 Block Public Access
	// is off; DARB-POST-008 1.2.0 counts the anonymous caller only through
	// its edge to the resource.
	"2.3.0": {
		"DARB-PATH-001@1.1.0", "DARB-PATH-002@1.1.0", "DARB-PATH-003@1.1.0",
		"DARB-POST-001@1.0.1", "DARB-POST-002@1.0.0", "DARB-POST-003@1.0.0", "DARB-POST-004@1.0.0",
		"DARB-POST-005@1.0.0", "DARB-POST-006@1.0.0", "DARB-POST-007@1.0.0", "DARB-POST-008@1.2.0", "DARB-POST-009@1.0.0",
		"DARB-POST-010@1.0.0",
	},
	// 2.4.0 (v0.5.0): DARB-POST-011 (hostNetwork), DARB-POST-012 (a service
	// account bound to cluster-admin) and DARB-POST-013 (an entry point
	// reaches an AWS administrator) and DARB-POST-014 (an entry point can
	// delete crown-jewel data) and DARB-POST-015 (an IAM identity is a
	// Kubernetes cluster administrator), DARB-POST-016 (console password
	// without MFA) and DARB-POST-017 (an access key older than 90 days).
	"2.4.0": {
		"DARB-PATH-001@1.1.0", "DARB-PATH-002@1.1.0", "DARB-PATH-003@1.1.0",
		"DARB-POST-001@1.0.1", "DARB-POST-002@1.0.0", "DARB-POST-003@1.0.0", "DARB-POST-004@1.0.0",
		"DARB-POST-005@1.0.0", "DARB-POST-006@1.0.0", "DARB-POST-007@1.0.0", "DARB-POST-008@1.2.0", "DARB-POST-009@1.0.0",
		"DARB-POST-010@1.0.0", "DARB-POST-011@1.0.0", "DARB-POST-012@1.0.0", "DARB-POST-013@1.0.0", "DARB-POST-014@1.0.0", "DARB-POST-015@1.0.0",
		"DARB-POST-016@1.0.0", "DARB-POST-017@1.0.0",
	},
	// 2.5.0 (v0.6.0): key management and authenticators (DARB-POST-018 to
	// 022: SC-12, SC-13, IA-5), container isolation and RBAC (DARB-POST-023
	// to 028: NIST SP 800-190 3.3, 3.4), and the weighted takeover rules
	// (DARB-POST-008 1.3.0, DARB-POST-012 to 015 1.1.0).
	"2.5.0": {
		"DARB-PATH-001@1.1.0", "DARB-PATH-002@1.1.0", "DARB-PATH-003@1.1.0",
		"DARB-POST-001@1.0.1", "DARB-POST-002@1.0.0", "DARB-POST-003@1.0.0", "DARB-POST-004@1.0.0",
		"DARB-POST-005@1.0.0", "DARB-POST-006@1.0.0", "DARB-POST-007@1.0.0", "DARB-POST-008@1.3.0", "DARB-POST-009@1.0.0",
		"DARB-POST-010@1.0.0", "DARB-POST-011@1.0.0", "DARB-POST-012@1.1.0", "DARB-POST-013@1.1.0", "DARB-POST-014@1.1.0", "DARB-POST-015@1.1.0",
		"DARB-POST-016@1.0.0", "DARB-POST-017@1.0.0", "DARB-POST-018@1.0.0", "DARB-POST-019@1.0.0", "DARB-POST-020@1.0.0",
		"DARB-POST-021@1.0.0", "DARB-POST-022@1.0.0", "DARB-POST-023@1.0.0", "DARB-POST-024@1.0.0", "DARB-POST-025@1.0.0",
		"DARB-POST-026@1.0.0", "DARB-POST-027@1.0.0", "DARB-POST-028@1.0.0",
	},
}

func TestCatalogVersion(t *testing.T) {
	reg, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range reg.Rules() {
		got = append(got, r.Meta().ID+"@"+r.Meta().Version)
	}
	slices.Sort(got)
	want, ok := pinned[Version]
	if !ok {
		t.Fatalf("catalog %s is not pinned; add its rule set: %s", Version, strings.Join(got, " "))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the rule set changed without a catalog version bump:%s got  %v%s want %v", "\t", got, "\t", want)
	}
	for _, v := range slices.Sorted(maps.Keys(pinned)) {
		if v != Version && slices.Equal(pinned[v], got) {
			t.Errorf("catalog %s has the same rule set as %s", Version, v)
		}
	}
}
