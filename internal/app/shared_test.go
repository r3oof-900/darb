package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Issue 45: the tests that only read an analysis (they render it as a
// report, or walk its graph) share one load and analysis per fixture
// variant and input set, where each ran its own. Tests that edit an input,
// a load or an analysis, the property tests, the tests that remediate, and
// the golden test's two runs keep their own.

// sharedDir holds the shared variants' one copy; TestMain removes it.
var sharedDir string

var (
	sharedMu       sync.Mutex
	sharedVariants = map[string]*sharedVariant{}
)

type sharedVariant struct {
	once  sync.Once
	scans map[string]*sharedScan
	err   error
}

// sharedScan is one input set of a variant, loaded and analyzed. Read it
// only: other tests read it at the same time.
type sharedScan struct {
	in *Inputs
	l  *Loaded
	a  *Analysis
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "darb-app-shared-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sharedDir = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// sharedScans: the fixture variant at src (a directory), loaded and
// analyzed once for every test that only reads it, by input set (the
// golden file it is checked against, as scansFor names them).
func sharedScans(t *testing.T, src string) map[string]*sharedScan {
	t.Helper()
	sharedMu.Lock()
	v, ok := sharedVariants[src]
	if !ok {
		v = &sharedVariant{}
		sharedVariants[src] = v
	}
	sharedMu.Unlock()
	v.once.Do(func() {
		// Set first: should scansFor stop this test (t.Fatal), the
		// tests waiting on the same load fail too, rather than read none.
		v.err = fmt.Errorf("%s: its shared load stopped in another test", src)
		v.scans, v.err = scanShared(t, src)
	})
	if v.err != nil {
		t.Fatal(v.err)
	}
	return v.scans
}

// scanShared copies src under sharedDir and loads and analyzes each of its
// input sets. A t.Fatal in scansFor stops the test that ran it; the others
// then see the error set before.
func scanShared(t *testing.T, src string) (map[string]*sharedScan, error) {
	dst, err := os.MkdirTemp(sharedDir, filepath.Base(src)+"-*")
	if err != nil {
		return nil, err
	}
	if err := copyTreeTo(src, dst); err != nil {
		return nil, err
	}
	out := map[string]*sharedScan{}
	for golden, in := range scansFor(t, dst) {
		l, err := Load(context.Background(), in)
		if err != nil {
			return nil, fmt.Errorf("%s (%s): %w", src, golden, err)
		}
		a, err := Analyze(l, in.Config, DefaultFailOn)
		if err != nil {
			return nil, fmt.Errorf("%s (%s): %w", src, golden, err)
		}
		out[golden] = &sharedScan{in, l, a}
	}
	return out, nil
}
