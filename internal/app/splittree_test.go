package app

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/coverage"
)

// Item 30: a cluster's manifests split by kind (workloads/,
// service-accounts/, rbac/) are found by `darb scan <dir>` as three
// directories. They are read as one cluster: the same findings and the
// same gaps as --k8s on their root, and no "is not in the input" gap.
// Each directory is still an input of its own (its own digest).
func TestSplitTreeIsOneCluster(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"vulnerable", "fixed"} {
		t.Run(v, func(t *testing.T) {
			dir := copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", "35_k8s_split_tree", v))
			split := scansFor(t, dir)["normalized.golden.json"]
			if got := k8sPaths(split.K8sDirs); !slices.Equal(got, []string{"k8s/rbac", "k8s/service-accounts", "k8s/workloads"}) {
				t.Fatalf("detected %v: the test needs the split tree as three inputs", got)
			}
			root := *split
			root.K8sDirs = []K8sDir{{Path: "k8s"}}
			ls, lr := mustLoad(t, split), mustLoad(t, &root)
			for _, g := range ls.Gaps {
				if g.Kind == coverage.KindUnresolved && g.Source != "normalize-terraform" {
					t.Errorf("gap across the split: %+v", g)
				}
			}
			if len(ls.Gaps) != len(lr.Gaps) {
				t.Errorf("gaps: split %d, root %d", len(ls.Gaps), len(lr.Gaps))
			}
			fs, fr := findingKeys(t, ls, split), findingKeys(t, lr, &root)
			if !slices.Equal(fs, fr) {
				t.Errorf("findings differ:\nsplit %v\nroot  %v", fs, fr)
			}
			var manifests []string
			for _, in := range ls.Inputs {
				if in.Kind == inputK8sManifests {
					manifests = append(manifests, in.Path+"="+in.Cluster)
				}
			}
			const prod = "=arn:aws:eks:us-east-1:111122223333:cluster/prod"
			if !slices.Equal(manifests, []string{"k8s/rbac" + prod, "k8s/service-accounts" + prod, "k8s/workloads" + prod}) {
				t.Errorf("inputs %v", manifests)
			}
		})
	}
}

func k8sPaths(dirs []K8sDir) []string {
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		out = append(out, d.Path)
	}
	return out
}

func mustLoad(t *testing.T, in *Inputs) *Loaded {
	t.Helper()
	l, err := Load(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// findingKeys: each finding as rule, fingerprint, status, confidence, path
// and cut.
func findingKeys(t *testing.T, l *Loaded, in *Inputs) []string {
	t.Helper()
	a, err := Analyze(l, in.Config, DefaultFailOn)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(a.Findings))
	for i := range a.Findings {
		f := &a.Findings[i]
		out = append(out, strings.Join([]string{
			f.Rule, f.Fingerprint, f.Status, f.Confidence,
			strings.Join(f.Path, " | "), strings.Join(f.Chokepoints, "; "),
		}, " "))
	}
	slices.Sort(out)
	return out
}
