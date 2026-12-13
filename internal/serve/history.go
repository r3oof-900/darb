package serve

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/r3oof-900/darb/pkg/schema"
)

// History (10.1.8): the reports of this server's scans, newest last, at
// most maxHistory; the page switches between them and compares two.

const maxHistory = 20

type historyItem struct {
	id    string
	label string
	l     *loaded
}

type history struct {
	mu    sync.Mutex
	items []historyItem
}

func (h *history) add(label string, l *loaded) {
	id, err := scanID()
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.items = append(h.items, historyItem{id: id, label: label, l: l})
	if len(h.items) > maxHistory {
		h.items = h.items[len(h.items)-maxHistory:]
	}
}

func (h *history) find(id string) *historyItem {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.items {
		if h.items[i].id == id {
			it := h.items[i]
			return &it
		}
	}
	return nil
}

type historyEntry struct {
	ID      string         `json:"id"`
	Label   string         `json:"label"`
	At      string         `json:"at"`
	Summary schema.Summary `json:"summary"`
	Current bool           `json:"current"`
}

// historyList is GET /api/v1/history.
func (s *Server) historyList(w http.ResponseWriter, _ *http.Request) {
	cur := s.cur.Load()
	s.hist.mu.Lock()
	out := make([]historyEntry, 0, len(s.hist.items))
	for _, it := range s.hist.items {
		out = append(out, historyEntry{ID: it.id, Label: it.label, At: it.l.at.Format(time.RFC3339), Summary: it.l.rep.Summary, Current: it.l == cur})
	}
	s.hist.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"scans": out})
}

// historySelect is POST /api/v1/history/{id}/select: that scan's report
// (and its fixer) is the one served again.
func (s *Server) historySelect(w http.ResponseWriter, r *http.Request) {
	it := s.hist.find(r.PathValue("id"))
	if it == nil {
		failCode(w, http.StatusNotFound, "no_scan", "no such scan in this server's history")
		return
	}
	s.cur.Store(it.l)
	writeJSON(w, http.StatusOK, map[string]string{"id": it.id})
}

// historyCompare is GET /api/v1/history/{id}/compare[?with=ID]: the scan
// against another (default: the scan before it), by --baseline's rule.
func (s *Server) historyCompare(w http.ResponseWriter, r *http.Request) {
	t, ok := s.scanner.(Tools)
	if !ok {
		failCode(w, http.StatusNotFound, "tools_off", "not available in this server")
		return
	}
	it := s.hist.find(r.PathValue("id"))
	var prev *historyItem
	if with := r.URL.Query().Get("with"); with != "" {
		prev = s.hist.find(with)
	} else if it != nil {
		prev = s.hist.before(it.id)
	}
	if it == nil || prev == nil {
		failCode(w, http.StatusNotFound, "no_scan", "two scans of this server's history are needed to compare")
		return
	}
	c := t.Compare(it.l.rep, prev.l.rep)
	writeJSON(w, http.StatusOK, map[string]any{"id": it.id, "with": prev.id, "new": c.New, "unchanged": c.Unchanged, "resolved": c.Resolved})
}

func (h *history) before(id string) *historyItem {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.items {
		if h.items[i].id == id && i > 0 {
			it := h.items[i-1]
			return &it
		}
	}
	return nil
}

// scanLabel: what a scan read, in words, for the history (names only).
func scanLabel(req *ScanRequest) string {
	var parts []string
	if req.Local != nil && !req.Local.Empty() {
		parts = append(parts, "local files")
	}
	if req.AWSProfile != "" {
		parts = append(parts, "AWS profile "+req.AWSProfile)
	}
	if req.AWSKeys {
		parts = append(parts, "AWS keys")
	}
	if len(req.K8sContexts) > 0 {
		parts = append(parts, "Kubernetes "+strings.Join(req.K8sContexts, ", "))
	}
	return strings.Join(parts, "; ")
}
