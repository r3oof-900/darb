package serve

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/r3oof-900/darb/pkg/schema"
)

// Live scans (PR 8.3, docs/API.md): the browser chooses among names the
// server read from the local configuration files, never a path, a value or
// a credential; the server resolves the credentials and runs the scan
// darb scan --live-aws runs, read only, one at a time.

// Sources is GET /api/v1/sources: the names a live scan may use.
type Sources struct {
	// AWSProfiles: the profiles of the AWS config file (~/.aws/config or
	// AWS_CONFIG_FILE); the credentials file is not read.
	AWSProfiles []string `json:"aws_profiles"`
	// K8sContexts: the contexts of the kubeconfig ($KUBECONFIG, then
	// ~/.kube/config); only their names.
	K8sContexts []string `json:"k8s_contexts"`
	// Regions: the regions named in the AWS config file and the
	// environment (AWS_REGION, AWS_DEFAULT_REGION).
	Regions []string `json:"regions"`
}

// ScanRequest is POST /api/v1/scans' body. Every name is one of the
// sources; an empty AWSProfile scans no AWS account, empty Regions scan
// the profile's own region.
type ScanRequest struct {
	AWSProfile  string   `json:"aws_profile"`
	Regions     []string `json:"regions"`
	K8sContexts []string `json:"k8s_contexts"`
	// AWSKeys: scan AWS with the keys this session set (POST
	// /api/v1/aws/credentials) instead of a profile.
	AWSKeys bool `json:"aws_keys"`
	// AssumeRoles: darb scan --aws-assume-role, each a role ARN; with
	// ExternalID, --aws-external-id.
	AssumeRoles []string `json:"aws_assume_roles"`
	ExternalID  string   `json:"aws_external_id"`
	// Local: files below an allowed directory (localfs.go).
	Local *LocalInputs `json:"local"`
	// Fixes: darb scan --fixes.
	Fixes bool `json:"fixes"`
	// Keys: the session's keys, set by the server, never by the page.
	Keys *AWSKeys `json:"-"`
}

// awsLive: the request scans AWS live.
func (r *ScanRequest) awsLive() bool { return r.AWSProfile != "" || r.AWSKeys }

// Scanner runs live scans for darb serve (internal/cli runs them through
// the pipeline of darb scan).
type Scanner interface {
	// Sources reads the names, never a credential.
	Sources() (*Sources, error)
	// Scan runs one scan, read only, telling feed as it goes. It returns
	// the report and the fixer of its path findings, or an error (ctx's,
	// when cancelled).
	Scan(ctx context.Context, req *ScanRequest, feed *Feed) (*schema.Report, Fixer, error)
}

// Scan states.
const (
	stateRunning   = "running"
	stateDone      = "done"
	stateFailed    = "failed"
	stateCancelled = "cancelled"
)

// liveScan is one scan: the last one stays (its events can be read again)
// until the next starts.
type liveScan struct {
	id     string
	cancel context.CancelFunc
	feed   *Feed
	state  string // guarded by scans.mu
}

// scans holds the current scan; one runs at a time.
type scans struct {
	mu      sync.Mutex
	current *liveScan
	wg      sync.WaitGroup
}

func (sc *scans) get(id string) (s *liveScan, state string) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.current == nil || sc.current.id != id {
		return nil, ""
	}
	return sc.current, sc.current.state
}

// wait waits for the scan's goroutine to end, until ctx is done.
func (sc *scans) wait(ctx context.Context) {
	ended := make(chan struct{})
	go func() {
		sc.wg.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-ctx.Done():
	}
}

// maxNames bounds the regions and the contexts of one request.
const maxNames = 64

func (s *Server) sources(w http.ResponseWriter, _ *http.Request) {
	if s.scanner == nil {
		fail(w, http.StatusNotFound, "live scans are not available")
		return
	}
	src, err := s.scanner.Sources()
	if err != nil {
		fail(w, http.StatusInternalServerError, clean(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, nonNilSources(src))
}

func nonNilSources(src *Sources) *Sources {
	return &Sources{AWSProfiles: nonNil(src.AWSProfiles), K8sContexts: nonNil(src.K8sContexts), Regions: nonNil(src.Regions)}
}

// startScan is POST /api/v1/scans: 202 and the scan's id; 400 for a name
// that is not a source; 409 while a scan runs.
func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	if s.scanner == nil {
		fail(w, http.StatusNotFound, "live scans are not available")
		return
	}
	req, ok := s.scanRequest(w, r)
	if !ok {
		return
	}
	s.startJob(w, func(ctx context.Context, ls *liveScan) { s.run(ctx, ls, req) }) //nolint:contextcheck // the scan outlives the request; Run's ctx cancels it
}

// startJob starts a scan or a collection in the one slot: 202 and its id,
// or 409 while another runs. The job outlives the request (it runs until
// it ends or is cancelled): its context is the server's.
func (s *Server) startJob(w http.ResponseWriter, job func(ctx context.Context, ls *liveScan)) {
	id, err := scanID()
	if err != nil {
		fail(w, http.StatusInternalServerError, "no scan id")
		return
	}
	ctx, cancel := context.WithCancel(s.base)
	ls := &liveScan{id: id, cancel: cancel, feed: newFeed(), state: stateRunning}
	s.scans.mu.Lock()
	if cur := s.scans.current; cur != nil && cur.state == stateRunning {
		s.scans.mu.Unlock()
		cancel()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a scan is running: one at a time", "id": cur.id})
		return
	}
	s.scans.current = ls
	s.scans.wg.Add(1)
	s.scans.mu.Unlock()
	go func() {
		defer s.scans.wg.Done()
		defer ls.cancel()
		job(ctx, ls)
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id, "events": "/api/v1/scans/" + id + "/events"})
}

// scanRequest reads and checks POST /api/v1/scans' body: the names, the
// local paths (resolved in place), and the session's keys when it asks
// for them. It has answered when it returns false.
func (s *Server) scanRequest(w http.ResponseWriter, r *http.Request) (*ScanRequest, bool) {
	var req ScanRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		fail(w, http.StatusBadRequest, "the body is {\"aws_profile\" or \"aws_keys\", \"regions\", \"aws_assume_roles\", \"k8s_contexts\", \"local\", \"fixes\"} (docs/API.md)")
		return nil, false
	}
	src, err := s.scanner.Sources()
	if err != nil {
		fail(w, http.StatusInternalServerError, clean(err.Error()))
		return nil, false
	}
	if msg := checkRequest(&req, src); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return nil, false
	}
	if err := s.checkLocal(req.Local); err != nil {
		failCode(w, http.StatusBadRequest, "fs_refused", err.Error())
		return nil, false
	}
	if req.AWSKeys {
		k := s.keys.get(s.sessionID(r), true)
		if k == nil {
			failCode(w, http.StatusConflict, "aws_keys_unset", "no AWS keys are set for this session (or they were forgotten after an hour unused): enter them again")
			return nil, false
		}
		keys := k.keys
		req.Keys = &keys
		if len(req.Regions) == 0 {
			req.Regions = []string{k.region}
		}
	}
	return &req, true
}

// roleARN: an IAM role's ARN.
var roleARN = regexp.MustCompile(`^arn:aws(-cn|-us-gov|-iso[a-z-]*)?:iam::\d{12}:role/[\w+=,.@/-]{1,512}$`)

// checkRequest: every name is one of the sources, at most once; something
// is scanned. The message names no value from the request.
func checkRequest(req *ScanRequest, src *Sources) string {
	switch {
	case !req.awsLive() && len(req.K8sContexts) == 0 && req.Local.Empty():
		return "nothing to scan: choose local files, an AWS profile or keys, or a Kubernetes context"
	case !allIn(req.K8sContexts, src.K8sContexts):
		return "k8s_contexts: every context is one of GET /api/v1/sources, at most once"
	}
	return checkAWS(req, src)
}

// checkAWS checks the live AWS part of a request.
func checkAWS(req *ScanRequest, src *Sources) string {
	switch {
	case req.AWSProfile != "" && req.AWSKeys:
		return "aws_profile or aws_keys, not both"
	case req.AWSProfile != "" && !slices.Contains(src.AWSProfiles, req.AWSProfile):
		return "aws_profile is not one of the AWS profiles of GET /api/v1/sources"
	case !req.awsLive() && (len(req.Regions) > 0 || len(req.AssumeRoles) > 0 || req.ExternalID != ""):
		return "regions and roles belong to a live AWS scan: choose a profile or keys"
	case !req.AWSKeys && !allIn(req.Regions, src.Regions):
		return "regions: every region is one of GET /api/v1/sources, at most once"
	case req.AWSKeys && !allMatch(req.Regions, regionPattern):
		return "regions: every region is a region name, like us-east-1, at most once"
	}
	return checkRoles(req)
}

// checkRoles checks the roles to assume and their external ID.
func checkRoles(req *ScanRequest) string {
	switch {
	case !allMatch(req.AssumeRoles, roleARN):
		return "aws_assume_roles: every role is an IAM role ARN (arn:aws:iam::123456789012:role/NAME), at most once"
	case len(req.ExternalID) > 1224 || strings.ContainsAny(req.ExternalID, " \t\r\n"):
		return "aws_external_id is at most 1224 characters, no white space"
	}
	return ""
}

func allMatch(xs []string, re *regexp.Regexp) bool {
	if len(xs) > maxNames {
		return false
	}
	seen := map[string]bool{}
	for _, x := range xs {
		if seen[x] || !re.MatchString(x) {
			return false
		}
		seen[x] = true
	}
	return true
}

func allIn(names, allowed []string) bool {
	if len(names) > maxNames {
		return false
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] || !slices.Contains(allowed, n) {
			return false
		}
		seen[n] = true
	}
	return true
}

// scanID: 128 random bits, hex.
func scanID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// run runs the scan; when it succeeds its report is the one the read API
// serves from then on. The state changes before the last event is sent: a
// page that reads done may start the next scan at once.
func (s *Server) run(ctx context.Context, ls *liveScan, req *ScanRequest) {
	rep, fix, err := s.scanner.Scan(ctx, req, ls.feed)
	state := stateDone
	switch {
	case ctx.Err() != nil:
		state = stateCancelled
	case err != nil || rep == nil:
		state = stateFailed
	default:
		s.load(rep, fix)
		s.hist.add(scanLabel(req), s.cur.Load())
	}
	s.scans.mu.Lock()
	ls.state = state
	s.scans.mu.Unlock()
	switch state {
	case stateDone:
		ls.feed.finish(ls.id, rep)
	case stateCancelled:
		ls.feed.Log(&LogLine{Level: LogWarn, Code: CodeScanCancelled})
		ls.feed.fail(ls.id, CodeScanCancelled, "", true)
	default:
		if err == nil {
			err = errors.New("the scan returned no report")
		}
		ls.feed.Log(&LogLine{Level: LogCrit, Code: CodeScanFailed, Detail: err.Error()})
		ls.feed.fail(ls.id, CodeScanFailed, err.Error(), false)
	}
}

// cancelScan is POST /api/v1/scans/{id}/cancel: 202 while it runs (the
// error event follows), 409 once it has ended, 404 for another id.
func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request) {
	ls, state := s.scans.get(r.PathValue("id"))
	switch {
	case ls == nil:
		fail(w, http.StatusNotFound, "no such scan")
	case state != stateRunning:
		fail(w, http.StatusConflict, "the scan has ended ("+state+")")
	default:
		ls.cancel()
		writeJSON(w, http.StatusAccepted, map[string]string{"id": ls.id, "state": "cancelling"})
	}
}
