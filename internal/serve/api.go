package serve

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/r3oof-900/darb/pkg/schema"
)

// The read API (PR 8.2, docs/API.md): the loaded report (the snapshot
// darb serve scanned at start, then the last live scan that succeeded),
// held in memory, served in the structures of darb scan --format json
// (pkg/schema). Nothing here takes a path or starts a scan.

const (
	// defaultLimit and maxLimit: the page size of /paths (a larger limit
	// is lowered to maxLimit).
	defaultLimit = 50
	maxLimit     = 200
	// maxTop: the most paths /graph?top=N draws (never the whole graph).
	maxTop = 50
)

// report: the loaded report, or a 404 that says how to load one.
func (s *Server) report(w http.ResponseWriter) *schema.Report {
	rep := s.loadedReport()
	if rep == nil {
		fail(w, http.StatusNotFound, "no scan loaded: run a live scan, or start darb serve --snapshot DIR")
	}
	return rep
}

// findingsBody is GET /api/v1/findings: every finding, in the report's
// order (score, then rule, entry, jewel, resource), and the summary.
// Lanes: for each path finding (by fingerprint), the lane of each node of
// its path in order (its entry, then each hop's target), as the map draws
// the path alone: the page marks each name with its lane's icon.
type findingsBody struct {
	Summary  schema.Summary      `json:"summary"`
	Findings []schema.Finding    `json:"findings"`
	Lanes    map[string][]string `json:"lanes"`
}

func (s *Server) findings(w http.ResponseWriter, _ *http.Request) {
	rep := s.report(w)
	if rep == nil {
		return
	}
	writeJSON(w, http.StatusOK, findingsBody{Summary: rep.Summary, Findings: nonNil(rep.Findings), Lanes: pathLanes(rep.Findings)})
}

// pathLanes: each path finding's node lanes, in path order.
func pathLanes(fs []schema.Finding) map[string][]string {
	out := map[string][]string{}
	for i := range fs {
		f := &fs[i]
		if f.Kind != "path" || len(f.Hops) == 0 {
			continue
		}
		ls := []string{lane(f.Hops[0].FromKind, true, false)}
		for k, h := range f.Hops {
			ls = append(ls, lane(h.ToKind, false, k == len(f.Hops)-1))
		}
		out[f.Fingerprint] = ls
	}
	return out
}

// coverage is GET /api/v1/coverage: the loaded report's coverage, as the
// JSON report has it (what was collected, the gaps, the notes).
func (s *Server) coverage(w http.ResponseWriter, _ *http.Request) {
	rep := s.report(w)
	if rep == nil {
		return
	}
	c := rep.Coverage
	c.Gaps, c.Notes = nonNil(c.Gaps), nonNil(c.Notes)
	writeJSON(w, http.StatusOK, c)
}

// pathFindings: the path findings, most severe first (the severity's rank,
// then the score; the report's order on a tie).
func pathFindings(rep *schema.Report) []schema.Finding {
	var out []schema.Finding
	for i := range rep.Findings {
		if rep.Findings[i].Kind == "path" {
			out = append(out, rep.Findings[i])
		}
	}
	rank := func(sev string) int {
		if i := slices.Index([]string{"critical", "high", "medium", "low", "info"}, sev); i >= 0 {
			return i
		}
		return 5
	}
	slices.SortStableFunc(out, func(a, b schema.Finding) int {
		if d := rank(a.Severity) - rank(b.Severity); d != 0 {
			return d
		}
		return b.Score - a.Score
	})
	return out
}

// pathsBody is GET /api/v1/paths: one page of the path findings; each is
// identified by its fingerprint. next_cursor, when set, asks for the next
// page.
type pathsBody struct {
	Paths      []schema.Finding `json:"paths"`
	Total      int              `json:"total"`
	NextCursor string           `json:"next_cursor,omitempty"`
}

func (s *Server) paths(w http.ResponseWriter, r *http.Request) {
	rep := s.report(w)
	if rep == nil {
		return
	}
	q := r.URL.Query()
	limit := defaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			fail(w, http.StatusBadRequest, "limit is a positive number (at most 200)")
			return
		}
		limit = min(n, maxLimit)
	}
	ps := pathFindings(rep)
	off, ok := decodeCursor(q.Get("cursor"), len(ps))
	if !ok {
		fail(w, http.StatusBadRequest, "cursor is a next_cursor this server returned")
		return
	}
	end := min(off+limit, len(ps))
	body := pathsBody{Paths: nonNil(ps[off:end]), Total: len(ps)}
	if end < len(ps) {
		body.NextCursor = encodeCursor(end)
	}
	writeJSON(w, http.StatusOK, body)
}

// A cursor is the offset of the next page, opaque to the page: the report
// does not change while the server runs.
func encodeCursor(off int) string {
	return base64.RawURLEncoding.EncodeToString([]byte("o" + strconv.Itoa(off)))
}

func decodeCursor(c string, total int) (int, bool) {
	if c == "" {
		return 0, true
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil || len(b) < 2 || b[0] != 'o' {
		return 0, false
	}
	off, err := strconv.Atoi(string(b[1:]))
	if err != nil || off < 0 || off > total {
		return 0, false
	}
	return off, true
}

// fixesBody is GET /api/v1/fixes: the fix of every path finding, in the
// order of /paths, read only (previewing and applying come with PR 8.6).
type fixesBody struct {
	Fixes   []fixEntry `json:"fixes"`
	Summary fixSummary `json:"summary"`
}

// fixEntry: a path finding's fix, in the fields and names of its finding.
type fixEntry struct {
	Fingerprint          string              `json:"fingerprint"`
	Rule                 string              `json:"rule"`
	Severity             string              `json:"severity"`
	Score                int                 `json:"score"`
	Entry                string              `json:"entry"`
	Jewel                string              `json:"jewel"`
	Chokepoints          []string            `json:"chokepoints,omitempty"`
	CutCost              int64               `json:"cut_cost,omitempty"`
	NoFix                bool                `json:"no_fix_within_constraints,omitempty"`
	Fix                  []schema.FixStep    `json:"fix,omitempty"`
	OtherSideFix         []schema.FixStep    `json:"other_side_fix,omitempty"`
	AlternativeFix       []string            `json:"alternative_fix,omitempty"`
	AlternativeFixDetail []schema.FixStep    `json:"alternative_fix_detail,omitempty"`
	AlternativeCost      int64               `json:"alternative_cost,omitempty"`
	RemediationStatus    string              `json:"remediation_status,omitempty"`
	Remediation          *schema.Remediation `json:"remediation,omitempty"`
}

func (s *Server) fixes(w http.ResponseWriter, _ *http.Request) {
	rep := s.report(w)
	if rep == nil {
		return
	}
	ps := pathFindings(rep)
	body := fixesBody{Fixes: []fixEntry{}, Summary: summarizeFixes(ps)}
	for i := range ps {
		f := &ps[i]
		body.Fixes = append(body.Fixes, fixEntry{
			Fingerprint: f.Fingerprint, Rule: f.Rule, Severity: f.Severity, Score: f.Score, Entry: f.Entry, Jewel: f.Jewel,
			Chokepoints: f.Chokepoints, CutCost: f.CutCost, NoFix: f.NoFix, Fix: f.Fix, OtherSideFix: f.OtherSideFix,
			AlternativeFix: f.AlternativeFix, AlternativeFixDetail: f.AlternativeFixDetail, AlternativeCost: f.AlternativeCost,
			RemediationStatus: f.RemediationStatus, Remediation: f.Remediation,
		})
	}
	writeJSON(w, http.StatusOK, body)
}

func nonNil[T any](xs []T) []T {
	if xs == nil {
		return []T{}
	}
	return xs
}

// isK8sIdentity: a Kubernetes service account, user, group or RBAC
// subject, by the report's node kinds (hops' from_kind and to_kind).
func isK8sIdentity(kind string) bool {
	return kind == "k8s:serviceaccount" || kind == "k8s:user" || kind == "k8s:group" ||
		strings.HasPrefix(kind, "k8s:subject") || strings.HasPrefix(kind, "k8s:rbac")
}

// lane is where a node sits in a drawn path: the entry, an identity it
// becomes, the access it uses, the jewel.
func lane(kind string, first, last bool) string {
	switch {
	case last:
		return "jewel"
	case first:
		return "entry"
	case strings.Contains(kind, ":iam:") || strings.Contains(kind, "principal") || isK8sIdentity(kind):
		return "identity"
	}
	return "access"
}
