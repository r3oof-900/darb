package app

import (
	"context"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"

	"github.com/r3oof-900/darb/internal/graph"
)

// A fingerprint names the problem, not its fix (DESIGN.md §8): whatever the
// cut costs, every finding of every fixture keeps its fingerprint. The weight
// table drawn here is remediation.cut_costs, the one users can set; it moves
// the cut, which the test checks really happens, so the property is not
// vacuous. Each variant draws its own tables, in parallel (issue 45).
func TestFingerprintsIgnoreWeights(t *testing.T) {
	t.Parallel()
	variants, err := filepath.Glob(filepath.Join(repoRoot(t), "tests", "fixtures", "*", "*", "expected.json"))
	if err != nil || len(variants) == 0 {
		t.Fatalf("fixtures: %v", err)
	}
	kinds := []graph.Kind{
		graph.RunsAs, graph.CanEscalate, graph.Assumes, graph.MapsTo, graph.NodeRole,
		graph.CanRead, graph.CanDecrypt, graph.CanReadPlaintext, graph.ExposedTo, graph.Protects,
	}
	var moved atomic.Int64
	t.Run("variants", func(t *testing.T) {
		for _, file := range variants {
			if strings.Contains(filepath.ToSlash(file), "34_shortest_paths/vulnerable") {
				continue // built to pass the path cap: an analysis costs 100 times the others (item 25); nothing here is specific to it
			}
			variant := filepath.Dir(file)
			name := filepath.Base(filepath.Dir(variant)) + "/" + filepath.Base(variant)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				in := scansFor(t, copyTree(t, variant))["normalized.golden.json"]
				l, err := Load(context.Background(), in)
				if err != nil {
					t.Fatal(err)
				}
				a, err := Analyze(l, in.Config, DefaultFailOn)
				if err != nil {
					t.Fatal(err)
				}
				if len(a.Findings) == 0 {
					return
				}
				prints, cuts := summary(a)
				rapid.Check(t, func(rt *rapid.T) {
					costs := map[string]int{}
					for _, k := range kinds {
						if rapid.Bool().Draw(rt, "set "+string(k)) {
							costs[string(k)] = rapid.IntRange(1, 1000).Draw(rt, string(k))
						}
					}
					cfg := *in.Config
					cfg.Remediation.CutCosts = maps.Clone(costs)
					a, err := Analyze(l, &cfg, DefaultFailOn)
					if err != nil {
						rt.Fatal(err)
					}
					got, gotCuts := summary(a)
					if !slices.Equal(got, prints) {
						rt.Fatalf("%s: fingerprints changed with cut costs %v:\n%v\n%v", name, costs, prints, got)
					}
					if !maps.Equal(gotCuts, cuts) {
						moved.Add(1)
					}
				})
			})
		}
	})
	if moved.Load() == 0 {
		t.Fatal("no drawn weight table moved any cut: the property tested nothing")
	}
}

func summary(a *Analysis) (prints []string, cuts map[string]string) {
	cuts = map[string]string{}
	for i := range a.Findings {
		f := &a.Findings[i]
		prints = append(prints, f.Fingerprint)
		cuts[f.Fingerprint] = strings.Join(f.Chokepoints, "; ")
	}
	slices.Sort(prints)
	return prints, cuts
}
