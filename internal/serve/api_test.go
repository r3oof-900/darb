package serve

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/r3oof-900/darb/pkg/schema"
)

// Synthetic names only (account 111122223333, the scenarios' own).
const (
	tWorkload = "k8s:prod/app/Deployment/api"
	tSA       = "k8s:prod/app/ServiceAccount/api"
	tRole     = "arn:aws:iam::111122223333:role/app"
	tUser     = "arn:aws:iam::111122223333:user/ci"
	tKey      = "arn:aws:kms:us-east-1:111122223333:key/k"
	tBucket   = "arn:aws:s3:::example-data"
)

func hop(kind, from, fromKind, to, toKind string, parts ...schema.Hop) schema.Hop {
	return schema.Hop{Kind: kind, From: from, FromKind: fromKind, To: to, ToKind: toKind, Parts: parts}
}

func pathFinding(fp, sev string, score int, hops ...schema.Hop) schema.Finding {
	return schema.Finding{
		Rule: "DARB-PATH-001", Kind: "path", Fingerprint: fp, Severity: sev, Score: score,
		Entry: hops[0].From, Jewel: hops[len(hops)-1].To, Hops: hops, CutCost: 1,
		Fix: []schema.FixStep{{Edge: hops[0].Kind + " " + hops[0].From, Side: "identity", Kind: "narrow", Policy: "p", Cost: 1}},
	}
}

// testReport: in the report's order (score first), a critical path through
// a workload, its service account and a role to a bucket (a derived read:
// read, decrypt, protects), a high credential-leak path whose read is
// likely intended, a posture finding, a medium path, and many low paths
// (paging). The role's read of the bucket is declared intended.
func testReport() *schema.Report {
	read := hop("CAN_READ", tRole, "aws:iam:role", tBucket, "aws:s3:bucket")
	read.Cut = "cut"
	critical := pathFinding("fp-critical", "critical", 729,
		hop("RUNS_AS", tWorkload, "k8s:workload", tSA, "k8s:serviceaccount"),
		hop("ASSUMES", tSA, "k8s:serviceaccount", tRole, "aws:iam:role"),
		hop("CAN_READ_PLAINTEXT", tRole, "aws:iam:role", tBucket, "aws:s3:bucket",
			read,
			hop("CAN_DECRYPT", tRole, "aws:iam:role", tKey, "aws:kms:key"),
			hop("PROTECTS", tKey, "aws:kms:key", tBucket, "aws:s3:bucket")))
	leak := pathFinding("fp-high", "high", 630,
		hop("HOLDS_KEY", tUser+"#access-keys", "aws:iam:access-keys", tUser, "aws:iam:user"),
		hop("CAN_READ_PLAINTEXT", tUser, "aws:iam:user", tBucket, "aws:s3:bucket"))
	leak.LikelyIntended = []schema.LikelyIntended{{Principal: tUser, Resource: tBucket}}
	rep := &schema.Report{
		Summary: schema.Summary{Findings: 4},
		Findings: []schema.Finding{
			critical, leak,
			{Rule: "DARB-POST-008", Kind: "posture", Fingerprint: "fp-posture", Severity: "high", Score: 600, Resource: tRole},
			pathFinding("fp-medium", "medium", 441, hop("CAN_READ_PLAINTEXT", tUser, "aws:iam:user", tBucket, "aws:s3:bucket")),
		},
		IntendedAccess: []schema.IntendedAccess{{Principal: tRole, Action: "s3:GetObject", Resource: tBucket + "/*", Status: "verified"}},
	}
	for i := range 230 {
		rep.Findings = append(rep.Findings, pathFinding(fmt.Sprintf("fp-low-%03d", i), "low", 200-i/10,
			hop("CAN_READ_PLAINTEXT", tUser, "aws:iam:user", tBucket, "aws:s3:bucket")))
	}
	return rep
}

// reportFixture: a server serving rep, and a session on it.
func reportFixture(t *testing.T, rep *schema.Report) (f *fixture, get func(path string) (int, []byte)) {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}
	s, err := newServer(testPort, slog.New(slog.DiscardHandler), c.now, rep, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.sessions.newLaunch()
	if err != nil {
		t.Fatal(err)
	}
	f = &fixture{s: s, token: tok, logs: &bytes.Buffer{}, clock: c, t: t}
	cookie, header := f.login()
	get = func(path string) (int, []byte) {
		w := f.do(http.MethodGet, path, "", func(r *http.Request) { r.AddCookie(cookie); r.Header.Set(sessionHeader, header) })
		return w.Code, w.Body.Bytes()
	}
	return f, get
}

func TestReadAPINeedsASession(t *testing.T) {
	f, _ := reportFixture(t, testReport())
	for _, p := range []string{"/api/v1/findings", "/api/v1/paths", "/api/v1/graph?top=1", "/api/v1/fixes", "/api/v1/coverage", "/api/v1/status"} {
		if w := f.do(http.MethodGet, p, "", nil); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a session: %d, want 401", p, w.Code)
		}
	}
}

func TestNoScanLoaded(t *testing.T) {
	_, get := reportFixture(t, nil)
	for _, p := range []string{"/api/v1/findings", "/api/v1/paths", "/api/v1/graph?top=1", "/api/v1/fixes", "/api/v1/coverage"} {
		if code, body := get(p); code != http.StatusNotFound || !bytes.Contains(body, []byte("--snapshot")) {
			t.Errorf("%s with no scan: %d %s", p, code, body)
		}
	}
	code, body := get("/api/v1/status")
	var st struct {
		Scan     *schema.Summary
		LoadedAt *string `json:"loaded_at"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &st) != nil || st.Scan != nil || st.LoadedAt != nil {
		t.Errorf("status with no scan: %d %s", code, body)
	}
}

func TestFindingsInTheReportsOrder(t *testing.T) {
	rep := testReport()
	_, get := reportFixture(t, rep)
	code, body := get("/api/v1/findings")
	var got findingsBody
	if code != http.StatusOK || json.Unmarshal(body, &got) != nil {
		t.Fatalf("%d %s", code, body)
	}
	if len(got.Findings) != len(rep.Findings) {
		t.Fatalf("%d findings, want %d", len(got.Findings), len(rep.Findings))
	}
	for i := range rep.Findings {
		if got.Findings[i].Fingerprint != rep.Findings[i].Fingerprint || got.Findings[i].Score != rep.Findings[i].Score {
			t.Errorf("finding %d: %s %d, want %s %d", i, got.Findings[i].Fingerprint, got.Findings[i].Score, rep.Findings[i].Fingerprint, rep.Findings[i].Score)
		}
	}
}

// pathsPage reads one page of /api/v1/paths.
func pathsPage(t *testing.T, get func(string) (int, []byte), query url.Values) (int, pathsBody) {
	t.Helper()
	code, body := get("/api/v1/paths?" + query.Encode())
	var p pathsBody
	if code == http.StatusOK {
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatal(err)
		}
	}
	return code, p
}

func TestPathsArePagedMostSevereFirst(t *testing.T) {
	rep := testReport()
	_, get := reportFixture(t, rep)
	var want []string
	for i := range rep.Findings {
		if rep.Findings[i].Kind == "path" {
			want = append(want, rep.Findings[i].Fingerprint)
		}
	}
	_, first := pathsPage(t, get, nil)
	if len(first.Paths) != defaultLimit || first.Total != len(want) || first.NextCursor == "" {
		t.Errorf("the first page: %d paths of %d, cursor %q", len(first.Paths), first.Total, first.NextCursor)
	}
	if _, big := pathsPage(t, get, url.Values{"limit": {"500"}}); len(big.Paths) != maxLimit {
		t.Errorf("limit=500 gives %d paths, want the maximum, %d", len(big.Paths), maxLimit)
	}
	var got []string
	q := url.Values{"limit": {"70"}}
	for {
		code, p := pathsPage(t, get, q)
		if code != http.StatusOK {
			t.Fatalf("a page: %d", code)
		}
		for _, f := range p.Paths {
			got = append(got, f.Fingerprint)
		}
		if p.NextCursor == "" {
			break
		}
		q.Set("cursor", p.NextCursor)
	}
	if !slices.Equal(got, want) {
		t.Errorf("the pages hold %d paths, want every path once, most severe first (%d)", len(got), len(want))
	}
	for _, bad := range []url.Values{{"limit": {"0"}}, {"limit": {"-1"}}, {"limit": {"x"}}, {"cursor": {"nope"}}, {"cursor": {encodeCursor(len(want) + 1)}}} {
		if code, _ := pathsPage(t, get, bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d, want 400", bad, code)
		}
	}
}

func TestGraphOfAPathAndOfTheTopN(t *testing.T) {
	_, get := reportFixture(t, testReport())
	code, body := get("/api/v1/graph?path=fp-critical")
	var g graphBody
	if code != http.StatusOK || json.Unmarshal(body, &g) != nil {
		t.Fatalf("%d %s", code, body)
	}
	lanes := map[string]string{}
	for _, n := range g.Nodes {
		lanes[n.ID] = n.Lane
	}
	for id, want := range map[string]string{tWorkload: "entry", tSA: "identity", tRole: "identity", tKey: "access", tBucket: "jewel"} {
		if lanes[id] != want {
			t.Errorf("%s: lane %q, want %q", id, lanes[id], want)
		}
	}
	var parts, declared int
	for _, e := range g.Edges {
		if e.Part {
			parts++
		}
		if e.Intended == "declared" {
			declared++
			if e.From != tRole || e.To != tBucket {
				t.Errorf("declared intended: %s -> %s", e.From, e.To)
			}
		}
	}
	if parts != 3 || declared == 0 {
		t.Errorf("%d part edges (want the read, decrypt and protects: 3), %d declared intended", parts, declared)
	}
	_, body = get("/api/v1/graph?top=2")
	g = graphBody{}
	if err := json.Unmarshal(body, &g); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.Paths, []string{"fp-critical", "fp-high"}) {
		t.Errorf("top=2: %v", g.Paths)
	}
	likely := slices.ContainsFunc(g.Edges, func(e graphEdge) bool { return e.Intended == "likely" && e.From == tUser })
	if !likely {
		t.Error("top=2: the credential-leak read is not marked likely intended")
	}
	seen := map[[3]string]bool{}
	for _, e := range g.Edges {
		k := [3]string{e.From, e.To, e.Kind}
		if seen[k] {
			t.Errorf("an edge twice: %v", k)
		}
		seen[k] = true
	}
	for p, want := range map[string]int{
		"/api/v1/graph": 400, "/api/v1/graph?top=1&path=fp-high": 400, "/api/v1/graph?top=0": 400,
		"/api/v1/graph?top=51": 400, "/api/v1/graph?path=nope": 404, "/api/v1/graph?path=fp-posture": 404,
	} {
		if code, _ := get(p); code != want {
			t.Errorf("%s: %d, want %d", p, code, want)
		}
	}
}

// Choosing a path lights only its own edges: two paths share the bucket,
// and each edge names the paths it is on, so the other path's edges (and
// the shared node's other edges) never carry the chosen one. A derived
// read's parts are its own edges, marked part (the page draws them
// thinner) unless the edge is a hop of another drawn path.
func TestChoosingAPathLightsOnlyItsEdges(t *testing.T) {
	rep := testReport()
	_, get := reportFixture(t, rep)
	_, body := get("/api/v1/graph?top=2")
	var g graphBody
	if err := json.Unmarshal(body, &g); err != nil {
		t.Fatal(err)
	}
	hopOf := map[[3]string]bool{} // a hop of any drawn path
	for _, f := range rep.Findings[:2] {
		for _, h := range f.Hops {
			hopOf[[3]string{h.From, h.To, h.Kind}] = true
		}
	}
	own := func(f *schema.Finding) (all, parts map[[3]string]bool) {
		all, parts = map[[3]string]bool{}, map[[3]string]bool{}
		for _, h := range f.Hops {
			all[[3]string{h.From, h.To, h.Kind}] = true
			for _, p := range h.Parts {
				all[[3]string{p.From, p.To, p.Kind}] = true
				parts[[3]string{p.From, p.To, p.Kind}] = true
			}
		}
		return all, parts
	}
	shared := false
	for _, f := range rep.Findings[:2] {
		mine, parts := own(&f)
		lit := map[[3]string]bool{}
		for _, e := range g.Edges {
			k := [3]string{e.From, e.To, e.Kind}
			if slices.Contains(e.Paths, f.Fingerprint) {
				lit[k] = true
				if want := parts[k] && !hopOf[k]; e.Part != want {
					t.Errorf("%s: %v part=%v, want %v", f.Fingerprint, k, e.Part, want)
				}
			}
			if e.To == tBucket && !slices.Contains(e.Paths, f.Fingerprint) {
				shared = true // an edge into the shared node that this path is not on
			}
		}
		if !maps.Equal(lit, mine) {
			t.Errorf("%s lights %v, want its own edges %v", f.Fingerprint, lit, mine)
		}
	}
	if !shared {
		t.Error("the two paths share no node: the test proves nothing")
	}
}

// The coverage route serves the report's coverage as it is; status says
// when this server loaded the report (its clock: the fixture's).
func TestCoverageAndWhenTheReportWasLoaded(t *testing.T) {
	rep := testReport()
	rep.Coverage = schema.Coverage{Collected: 12, Gaps: []schema.Gap{{Kind: "access-denied", Source: "aws-live", API: "s3:GetBucketPolicy", Detail: "AccessDenied"}}}
	_, get := reportFixture(t, rep)
	code, body := get("/api/v1/coverage")
	var c schema.Coverage
	if code != http.StatusOK || json.Unmarshal(body, &c) != nil || c.Collected != 12 || len(c.Gaps) != 1 || c.Gaps[0].API != "s3:GetBucketPolicy" || c.Notes == nil {
		t.Errorf("coverage: %d %s", code, body)
	}
	_, body = get("/api/v1/status")
	var st struct {
		CoverageGaps int    `json:"coverage_gaps"`
		LoadedAt     string `json:"loaded_at"`
	}
	if json.Unmarshal(body, &st) != nil || st.CoverageGaps != 1 || st.LoadedAt != "2026-12-06T10:00:00Z" {
		t.Errorf("status: %s", body)
	}
}

func TestFixesOfThePaths(t *testing.T) {
	rep := testReport()
	_, get := reportFixture(t, rep)
	code, body := get("/api/v1/fixes")
	var got fixesBody
	if code != http.StatusOK || json.Unmarshal(body, &got) != nil {
		t.Fatalf("%d %s", code, body)
	}
	if len(got.Fixes) != len(rep.Findings)-1 || got.Fixes[0].Fingerprint != "fp-critical" || got.Fixes[0].CutCost != 1 || len(got.Fixes[0].Fix) != 1 {
		t.Errorf("fixes: %d, the first %+v", len(got.Fixes), got.Fixes[0])
	}
	if slices.ContainsFunc(got.Fixes, func(f fixEntry) bool { return f.Fingerprint == "fp-posture" }) {
		t.Error("a posture finding in the fixes")
	}
}
