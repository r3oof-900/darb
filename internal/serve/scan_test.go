package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r3oof-900/darb/pkg/schema"
)

// Live scans with a deterministic fake scanner: no test reaches AWS or a
// cluster, and every name is synthetic.

// secretText: what an SDK error or a credentials file could put in a log
// line, made at run time from parts (gitleaks guards the repository).
func secretText() string {
	return "denied for " + "AK" + "IA" + strings.Repeat("Q", 16) + " with aws_secret_access_key = " + strings.Repeat("Q", 40)
}

type fakeScanner struct {
	src      Sources
	rep      *schema.Report
	fix      Fixer
	err      error
	hold     chan struct{} // set: Scan waits for it (or its ctx) before analysing
	started  chan struct{} // set: closed once Scan has collected
	mu       sync.Mutex
	requests []ScanRequest
}

func newFakeScanner(rep *schema.Report) *fakeScanner {
	return &fakeScanner{
		src: Sources{AWSProfiles: []string{"default", "audit"}, K8sContexts: []string{"kind-a", "kind-b"}, Regions: []string{"ap-southeast-2", "us-east-1"}},
		rep: rep,
	}
}

func (f *fakeScanner) Sources() (*Sources, error) {
	s := f.src
	return &s, nil
}

func (f *fakeScanner) Scan(ctx context.Context, req *ScanRequest, feed *Feed) (*schema.Report, Fixer, error) {
	f.mu.Lock()
	f.requests = append(f.requests, *req)
	f.mu.Unlock()
	feed.Phase("connect")
	feed.Phase("collect")
	feed.ServiceStarted("aws-live", "iam", "")
	for i := 1; i <= 500; i++ {
		feed.Progress(Progress{Calls: i, Services: 1})
	}
	feed.Log(&LogLine{Level: LogWarn, Code: CodeCallFailed, Service: "kms", Region: "us-east-1", API: "ListKeys", Detail: secretText()})
	feed.ServiceStarted("k8s-live", "kubernetes", "kind-a")
	feed.ServiceDone("aws-live", "iam", "", false, false)
	feed.Log(&LogLine{Level: LogOK, Code: CodeServiceDone, Service: "iam"})
	if f.started != nil {
		close(f.started)
	}
	if f.hold != nil {
		select {
		case <-f.hold:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	feed.Phase("analyze")
	feed.Phase("report")
	if f.err != nil {
		return nil, nil, f.err
	}
	return f.rep, f.fix, nil
}

// liveFixture: a server with the fake scanner, listening on an httptest
// server (SSE needs a real connection), and a session on it.
type liveFixture struct {
	*fixture
	scanner *fakeScanner
	srv     *httptest.Server
	cookie  *http.Cookie
	header  string
}

func newLiveFixture(t *testing.T, sc *fakeScanner) *liveFixture {
	t.Helper()
	f := newFixture(t)
	f.s.scanner = sc
	f.s.heartbeat = 20 * time.Millisecond
	lf := &liveFixture{fixture: f, scanner: sc}
	lf.cookie, lf.header = f.login()
	lf.srv = httptest.NewServer(f.s.handler)
	t.Cleanup(func() {
		lf.srv.Close()
		f.s.scans.wait(context.Background())
	})
	return lf
}

func (lf *liveFixture) authed(r *http.Request) {
	r.AddCookie(lf.cookie)
	r.Header.Set(sessionHeader, lf.header)
}

func (lf *liveFixture) post(path, body string) (code int, out map[string]string) {
	w := lf.do(http.MethodPost, path, body, lf.authed)
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

type sse struct {
	typ  string
	data string
}

// stream reads a scan's events over the real connection until the server
// ends the stream; heartbeats are counted, not returned.
func (lf *liveFixture) stream(id string) (evs []sse, beats int) {
	lf.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, lf.srv.URL+"/api/v1/scans/"+id+"/events", http.NoBody)
	if err != nil {
		lf.t.Fatal(err)
	}
	req.Host = "127.0.0.1:43210"
	lf.authed(req)
	resp, err := lf.srv.Client().Do(req)
	if err != nil {
		lf.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		lf.t.Fatalf("events: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(resp.Body)
	var cur sse
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == ": heartbeat":
			beats++
		case strings.HasPrefix(line, "event: "):
			cur.typ = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			cur.data = strings.TrimPrefix(line, "data: ")
		case line == "" && cur.typ != "":
			evs = append(evs, cur)
			cur = sse{}
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) {
		lf.t.Fatalf("reading the stream: %v", err)
	}
	return evs, beats
}

func types(evs []sse) []string {
	out := make([]string, len(evs))
	for i := range evs {
		out[i] = evs[i].typ
	}
	return out
}

// The events of a scan, in order and in shape; at its end the read API
// serves the new report.
func TestLiveScanEvents(t *testing.T) {
	rep := testReport()
	lf := newLiveFixture(t, newFakeScanner(rep))
	code, body := lf.post("/api/v1/scans", `{"aws_profile":"audit","regions":["us-east-1","ap-southeast-2"],"k8s_contexts":["kind-b"]}`)
	if code != http.StatusAccepted || len(body["id"]) != 32 || body["events"] != "/api/v1/scans/"+body["id"]+"/events" {
		t.Fatalf("start: %d %v", code, body)
	}
	evs, _ := lf.stream(body["id"])
	got := types(evs)
	paths := len(pathFindings(rep))
	// Phases in order; the services and logs between; every path, then done.
	var phases []string
	for _, e := range evs {
		if e.typ == "phase" {
			var p struct{ Phase string }
			if err := json.Unmarshal([]byte(e.data), &p); err != nil {
				t.Fatal(err)
			}
			phases = append(phases, p.Phase)
		}
	}
	if !slices.Equal(phases, []string{"connect", "collect", "analyze", "report"}) {
		t.Fatalf("phases %v", phases)
	}
	lastPhase := -1
	for i, typ := range got {
		if typ == "phase" {
			lastPhase = i
		}
	}
	if got[len(got)-1] != "done" || slices.Index(got, "path_found") < lastPhase {
		t.Fatalf("order: %v", got)
	}
	count := map[string]int{}
	for _, typ := range got {
		count[typ]++
	}
	if count["path_found"] != paths || count["service_started"] != 2 || count["service_done"] != 1 || count["log"] != 2 || count["progress"] < 1 || count["done"] != 1 || count["error"] != 0 {
		t.Fatalf("counts %v (paths %d)", count, paths)
	}
	var first pathFound
	if err := json.Unmarshal([]byte(evs[slices.Index(got, "path_found")].data), &first); err != nil || first.ID != "fp-critical" || first.Severity != "critical" {
		t.Fatalf("first path: %+v %v", first, err)
	}
	var done struct {
		ID      string
		Summary schema.Summary
		Paths   int
	}
	if err := json.Unmarshal([]byte(evs[len(evs)-1].data), &done); err != nil || done.ID != body["id"] || done.Paths != paths || done.Summary.Findings != rep.Summary.Findings {
		t.Fatalf("done: %+v %v", done, err)
	}
	// The scanner got the names as chosen.
	if r := lf.scanner.requests; len(r) != 1 || r[0].AWSProfile != "audit" || !slices.Equal(r[0].Regions, []string{"us-east-1", "ap-southeast-2"}) || !slices.Equal(r[0].K8sContexts, []string{"kind-b"}) {
		t.Fatalf("requests %+v", r)
	}
	// The read API serves the new report; status names the scan.
	w := lf.do(http.MethodGet, "/api/v1/paths?limit=1", "", lf.authed)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "fp-critical") {
		t.Fatalf("paths after the scan: %d %s", w.Code, w.Body)
	}
	w = lf.do(http.MethodGet, "/api/v1/status", "", lf.authed)
	if !strings.Contains(w.Body.String(), `"live_scan":{"id":"`+body["id"]+`","state":"done"}`) || !strings.Contains(w.Body.String(), `"live_scans":true`) {
		t.Fatalf("status: %s", w.Body)
	}
	// A second read of the stream replays the same events. Its progress is
	// one frame, first, with the latest counts: a reader that kept pace got
	// each update, a later reader gets them coalesced.
	again, _ := lf.stream(body["id"])
	if !slices.Equal(withoutProgress(types(again)), withoutProgress(got)) {
		t.Fatalf("replay differs:\n%v\n%v", types(again), got)
	}
	last := evs[slices.Index(got, "progress")]
	for _, e := range evs {
		if e.typ == "progress" {
			last = e
		}
	}
	if at := slices.Index(types(again), "progress"); at != 0 || again[0].data != last.data || len(again)-len(withoutProgress(types(again))) != 1 {
		t.Fatalf("replayed progress: %v %s (latest %s)", types(again), again[0].data, last.data)
	}
}

// withoutProgress: the event types but progress, which a reader may get
// coalesced.
func withoutProgress(typs []string) []string {
	return slices.DeleteFunc(slices.Clone(typs), func(t string) bool { return t == "progress" })
}

// No event carries a credential: a log line or an error that holds one is
// withheld, and says only which formats it held.
func TestLiveScanEventsCarryNoSecret(t *testing.T) {
	sc := newFakeScanner(nil)
	sc.err = errors.New("operation error STS: GetCallerIdentity, " + secretText())
	lf := newLiveFixture(t, sc)
	_, body := lf.post("/api/v1/scans", `{"aws_profile":"default"}`)
	evs, _ := lf.stream(body["id"])
	var all strings.Builder
	for _, e := range evs {
		all.WriteString(e.typ + " " + e.data + "\n")
	}
	for _, bad := range []string{"AKIA", "aws_secret", strings.Repeat("Q", 16)} {
		if strings.Contains(all.String(), bad) {
			t.Errorf("an event holds %q:\n%s", bad, all.String())
		}
	}
	if !strings.Contains(all.String(), "withheld: it held a secret (aws-access-key-id, aws-secret-access-key)") {
		t.Errorf("the withheld lines do not say why:\n%s", all.String())
	}
	if got := types(evs); got[len(got)-1] != "error" || slices.Contains(got, "done") || slices.Contains(got, "path_found") {
		t.Fatalf("a failed scan: %v", got)
	}
	if w := lf.do(http.MethodGet, "/api/v1/findings", "", lf.authed); w.Code != http.StatusNotFound {
		t.Errorf("a failed scan loaded a report: %d", w.Code)
	}
}

// Every name must be one of /sources: no free text, no path; and there must
// be something to scan.
func TestLiveScanRejectsUnknownNames(t *testing.T) {
	lf := newLiveFixture(t, newFakeScanner(testReport()))
	w := lf.do(http.MethodGet, "/api/v1/sources", "", lf.authed)
	if w.Code != http.StatusOK || w.Body.String() != `{"aws_profiles":["default","audit"],"k8s_contexts":["kind-a","kind-b"],"regions":["ap-southeast-2","us-east-1"]}`+"\n" {
		t.Fatalf("sources: %d %s", w.Code, w.Body)
	}
	for _, body := range []string{
		`{"aws_profile":"prod"}`,
		`{"aws_profile":"../../.aws/credentials"}`,
		`{"aws_profile":"default","regions":["eu-west-9"]}`,
		`{"aws_profile":"default","regions":["us-east-1","us-east-1"]}`,
		`{"k8s_contexts":["kind-c"]}`,
		`{"k8s_contexts":["kind-a","kind-a"]}`,
		`{"regions":["us-east-1"],"k8s_contexts":["kind-a"]}`,
		`{}`,
		`{"aws_profile":"default","kubeconfig":"/tmp/x"}`,
		`{"aws_profile":"default"} {"aws_profile":"audit"}`,
		`not json`,
	} {
		if code, _ := lf.post("/api/v1/scans", body); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, code)
		}
	}
	if len(lf.scanner.requests) != 0 {
		t.Fatalf("a rejected request was scanned: %+v", lf.scanner.requests)
	}
	// Without a session: 401; with no scanner: 404.
	if w := lf.do(http.MethodPost, "/api/v1/scans", `{"aws_profile":"default"}`, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", w.Code)
	}
	lf.s.scanner = nil
	if code, _ := lf.post("/api/v1/scans", `{"aws_profile":"default"}`); code != http.StatusNotFound {
		t.Errorf("no scanner: %d", code)
	}
}

// One scan at a time: a second is 409 while the first runs; cancelling
// ends it with error (cancelled) through its context; then a new one may
// start, and the cancelled scan's id answers 409.
func TestLiveScanOneAtATimeAndCancel(t *testing.T) {
	sc := newFakeScanner(testReport())
	sc.hold, sc.started = make(chan struct{}), make(chan struct{})
	lf := newLiveFixture(t, sc)
	code, first := lf.post("/api/v1/scans", `{"aws_profile":"default"}`)
	if code != http.StatusAccepted {
		t.Fatalf("first: %d", code)
	}
	<-sc.started
	if code, body := lf.post("/api/v1/scans", `{"k8s_contexts":["kind-a"]}`); code != http.StatusConflict || body["id"] != first["id"] {
		t.Fatalf("second while the first runs: %d %v", code, body)
	}
	if code, _ := lf.post("/api/v1/scans/"+strings.Repeat("0", 32)+"/cancel", `{}`); code != http.StatusNotFound {
		t.Fatalf("cancel another id: %d", code)
	}
	if code, body := lf.post("/api/v1/scans/"+first["id"]+"/cancel", `{}`); code != http.StatusAccepted || body["state"] != "cancelling" {
		t.Fatalf("cancel: %d %v", code, body)
	}
	evs, _ := lf.stream(first["id"])
	last := evs[len(evs)-1]
	var e struct {
		Code      string
		Cancelled bool
	}
	if err := json.Unmarshal([]byte(last.data), &e); last.typ != "error" || err != nil || !e.Cancelled || e.Code != CodeScanCancelled || slices.Contains(types(evs), "path_found") {
		t.Fatalf("after cancel: %v %+v", types(evs), e)
	}
	if code, _ := lf.post("/api/v1/scans/"+first["id"]+"/cancel", `{}`); code != http.StatusConflict {
		t.Fatalf("cancel an ended scan: %d", code)
	}
	if w := lf.do(http.MethodGet, "/api/v1/findings", "", lf.authed); w.Code != http.StatusNotFound {
		t.Fatalf("a cancelled scan loaded its report: %d", w.Code)
	}
	sc.hold, sc.started = nil, nil
	if code, _ := lf.post("/api/v1/scans", `{"k8s_contexts":["kind-a"]}`); code != http.StatusAccepted {
		t.Fatalf("a scan after the cancelled one: %d", code)
	}
}

// While nothing happens the stream sends heartbeats; an unknown scan id is
// 404.
func TestLiveScanHeartbeat(t *testing.T) {
	sc := newFakeScanner(testReport())
	sc.hold, sc.started = make(chan struct{}), make(chan struct{})
	lf := newLiveFixture(t, sc)
	_, body := lf.post("/api/v1/scans", `{"aws_profile":"default"}`)
	<-sc.started
	go func() {
		time.Sleep(150 * time.Millisecond)
		close(sc.hold)
	}()
	evs, beats := lf.stream(body["id"])
	if beats < 2 || evs[len(evs)-1].typ != "done" {
		t.Fatalf("heartbeats %d, events %v", beats, types(evs))
	}
	if w := lf.do(http.MethodGet, "/api/v1/scans/"+strings.Repeat("f", 32)+"/events", "", lf.authed); w.Code != http.StatusNotFound {
		t.Fatalf("unknown scan: %d", w.Code)
	}
}
