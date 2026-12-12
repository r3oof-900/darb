package app

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/report"
	"github.com/r3oof-900/darb/pkg/schema"
)

// Items 41-43, in one pass over every fixture. Item 41: a side of a
// principal's direct read or decrypt that holds only
// together with removing its rewrite of the same resource's policy never
// shows without requires. In every fixture: each such edge's side that
// changes a grant (narrow or revoke of statements) carries the
// requirement; only a detach or a resolve, which takes the rewrite away
// with the access, may omit it.
func TestConditionalSidesSayRequires(t *testing.T) {
	t.Parallel()
	variants, err := filepath.Glob(filepath.Join(repoRoot(t), "tests", "fixtures", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	conditional, cuts, required := 0, 0, 0
	for _, v := range variants {
		name := filepath.Base(filepath.Dir(v)) + "/" + filepath.Base(v)
		a := sharedScans(t, v)["normalized.golden.json"].a
		c, r := checkCuts(t, name, a) // items 42, 43, on the same analysis
		cuts, required = cuts+c, required+r
		g := a.AccessGraph
		rewrites := map[graph.NodeID]string{} // principal -> the evidence naming what it may rewrite
		for i := range g.NumEdges() {
			if e := g.Edge(graph.EdgeID(i)); e.Kind == graph.CanEscalate && e.Sub == "rewrite-resource-policy" {
				rewrites[e.From] = strings.Join(e.Evidence, " ")
			}
		}
		for i := range g.NumEdges() {
			e := g.Edge(graph.EdgeID(i))
			from := g.Node(e.From)
			if (e.Kind != graph.CanRead && e.Kind != graph.CanDecrypt) || (from.Kind != model.KindIAMRole && from.Kind != model.KindIAMUser) {
				continue
			}
			ev, ok := rewrites[e.From]
			if !ok || !strings.Contains(ev, g.Node(e.To).Identity) {
				continue
			}
			for _, fx := range e.Fixes {
				if len(fx.Grants) == 0 {
					continue // a detach or a resolve: it may take the rewrite away itself
				}
				conditional++
				if len(fx.Requires) == 0 {
					t.Errorf("%s: %s, side %s: holds only with the rewrite removed, and says nothing", name, g.Describe(graph.EdgeID(i)), fx.Side)
				}
			}
		}
	}
	if conditional == 0 {
		t.Fatal("no fixture has a side conditional on a rewrite: the check checks nothing")
	}
	t.Logf("items 42, 43: %d cuts checked, %d chosen sides conditional on a rewrite", cuts, required)
	if cuts == 0 || required == 0 {
		t.Fatal("the cut checks check nothing")
	}
}

// The requirement is said in every format. Item 45: a cut's list never
// shows one (another of its steps meets it), so no fixture's report holds
// one; the other sides keep theirs, and every renderer must say it. The
// report of scenario 29 rewrite_unknown_direct is given one on a fix step
// (markdown shows only the fix) and one on an other side.
func TestRequiresInEveryFormat(t *testing.T) {
	t.Parallel()
	in := scansFor(t, copyTree(t, filepath.Join(repoRoot(t), "tests", "fixtures", "29_credential_leak", "rewrite_unknown_direct")))["normalized.golden.json"]
	l, err := Load(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Analyze(l, in.Config, DefaultFailOn)
	if err != nil {
		t.Fatal(err)
	}
	r := Report(a, in.Config, DefaultFailOn)
	req := schema.Requirement{Remove: []string{"s3:PutBucketPolicy"}, From: "arn:aws:iam::111122223333:user/ci", On: "arn:aws:s3:::acme-customer-pii"}
	f := &r.Findings[slices.IndexFunc(r.Findings, func(f schema.Finding) bool { return len(f.Fix) > 0 })]
	f.Fix[0].Requires = []schema.Requirement{req}
	f.OtherSideFix = append(f.OtherSideFix, schema.FixStep{Edge: f.Fix[0].Edge, Side: "resource", Kind: "narrow", Policy: "a bucket policy", Cost: 2, Requires: []schema.Requirement{req}})
	const want = "only together with removing s3:PutBucketPolicy from arn:aws:iam::111122223333:user/ci on arn:aws:s3:::acme-customer-pii"
	for _, format := range []string{"console", "json", "sarif", "markdown", "html"} {
		var out bytes.Buffer
		if err := Write(&out, format, r); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		want := want
		if format == "markdown" || format == "html" {
			want = report.MaskAccountIDs(want) // the reports people share mask account IDs
		}
		if format == "json" {
			if !strings.Contains(text, `"requires": [`) || !strings.Contains(text, `"remove": [`) {
				t.Errorf("json: no structured requires")
			}
			continue
		}
		if !strings.Contains(text, want) && !slices.ContainsFunc([]string{want}, func(w string) bool { return strings.Contains(strings.ReplaceAll(text, "&#34;", `"`), w) }) {
			t.Errorf("%s does not say %q", format, want)
		}
	}
}
