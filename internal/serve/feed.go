package serve

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/r3oof-900/darb/internal/redact"
	"github.com/r3oof-900/darb/pkg/schema"
)

// The events of a live scan (PR 8.3, docs/API.md). A scan writes them to
// its feed and never waits for a reader: a slow or absent browser costs
// memory, bounded below, never time. Every reader replays the feed from
// its start, so a page that reconnects misses nothing that is kept.
//
// What is kept, and what a slow reader sees:
//   - phase, service_started, path_found, done and error are all kept, in
//     order, and none is ever dropped (their number is bounded by the
//     scan: a few phases, one event per service and per path finding);
//   - progress is one slot: a reader gets the latest counts when it
//     catches up, never a backlog (counts that were overtaken are
//     coalesced);
//   - log lines are kept up to maxLogs; past that they are counted, and one
//     last log line says how many were not kept.

// Log levels.
const (
	LogOK   = "ok"
	LogWarn = "warn"
	LogCrit = "crit"
)

// maxLogs bounds the log lines a scan keeps.
const maxLogs = 1000

// Progress is the count of a scan's work so far.
type Progress struct {
	Calls        int `json:"calls"`         // API calls (and listing pages) ended
	Failed       int `json:"failed"`        // of which failed (coverage gaps)
	Services     int `json:"services"`      // services started
	ServicesDone int `json:"services_done"` // services ended
}

// event is one server-sent event, its data already JSON.
type event struct {
	typ  string
	data []byte
}

// Feed is what a live scan tells darb serve as it runs. Its methods are
// safe for concurrent use; text that may hold a secret (a log line, an
// error) goes through clean here, before anything is kept or sent. The
// zero Feed is ready to use.
type Feed struct {
	mu       sync.Mutex
	events   []event // every event but progress, in order
	logs     int     // log lines kept
	dropped  int     // log lines not kept (past maxLogs)
	progress []byte  // the latest progress, JSON; nil before the first
	seq      int     // bumped on each progress
	ended    bool    // done or error sent: nothing follows
	changed  chan struct{}
}

func newFeed() *Feed { return &Feed{changed: make(chan struct{})} }

// Phase says the scan entered a phase (connect, collect, analyze, report).
func (f *Feed) Phase(name string) {
	f.add("phase", struct {
		Phase string `json:"phase"`
	}{name})
}

// ServiceStarted says a collector started a service (a region's KMS, a
// cluster's API server).
func (f *Feed) ServiceStarted(source, service, region string) {
	f.add("service_started", struct {
		Source  string `json:"source"`
		Service string `json:"service"`
		Region  string `json:"region,omitempty"`
	}{source, service, region})
}

// Progress replaces the counts; a reader that has not sent the previous
// counts yet sends only these.
func (f *Feed) Progress(p Progress) {
	data, err := json.Marshal(p)
	if err != nil {
		return // four ints: never
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ended {
		return
	}
	f.progress, f.seq = data, f.seq+1
	f.wake()
}

// Log adds a log line (level LogOK, LogWarn or LogCrit), redacted.
func (f *Feed) Log(level, message string) {
	f.mu.Lock()
	if f.logs >= maxLogs {
		f.dropped++
		f.mu.Unlock()
		return
	}
	f.logs++
	f.mu.Unlock()
	f.add("log", logLine{level, clean(message)})
}

// clean is what is sent of a text that may hold a secret (a log line, an
// error, an AWS SDK error included): the text, or, when internal/redact
// finds a secret in it, a line that says which formats were found and
// nothing else of the text (not even the name it was assigned to).
func clean(s string) string {
	r := redact.Redact(s)
	if r == s {
		return s
	}
	var found []string
	for _, m := range redactedMark().FindAllStringSubmatch(r, -1) {
		if !slices.Contains(found, m[1]) {
			found = append(found, m[1])
		}
	}
	return "this message was withheld: it held a secret (" + strings.Join(found, ", ") + ")"
}

func redactedMark() *regexp.Regexp { return regexp.MustCompile(`\[REDACTED:([a-z0-9-]+)\]`) }

type logLine struct {
	Level   string `json:"level"`
	Message string `json:"message"`
}

// pathFound: a path finding of the finished scan.
type pathFound struct {
	ID       string `json:"id"` // its fingerprint, as /api/v1/paths and /api/v1/graph?path= name it
	Severity string `json:"severity"`
	Score    int    `json:"score"`
	Title    string `json:"title"`
	Entry    string `json:"entry"`
	Jewel    string `json:"jewel"`
}

// finish sends the scan's path findings, most severe first, then done:
// the report is loaded (the read API serves it from now on).
func (f *Feed) finish(id string, rep *schema.Report) {
	paths := pathFindings(rep)
	for i := range paths {
		p := &paths[i]
		f.add("path_found", pathFound{ID: p.Fingerprint, Severity: p.Severity, Score: p.Score, Title: p.Title, Entry: p.Entry, Jewel: p.Jewel})
	}
	f.end("done", struct {
		ID      string         `json:"id"`
		Summary schema.Summary `json:"summary"`
		Paths   int            `json:"paths"`
	}{id, rep.Summary, len(paths)})
}

// fail sends error, redacted: the scan ended without a report (the one
// loaded before stays loaded).
func (f *Feed) fail(id, message string, cancelled bool) {
	f.end("error", struct {
		ID        string `json:"id"`
		Message   string `json:"message"`
		Cancelled bool   `json:"cancelled"`
	}{id, clean(message), cancelled})
}

// end sends the last event: first the last counts and the count of log
// lines not kept, so nothing is behind it.
func (f *Feed) end(typ string, v any) {
	f.mu.Lock()
	dropped := f.dropped
	f.mu.Unlock()
	if dropped > 0 {
		f.add("log", logLine{LogWarn, fmt.Sprintf("%d more log lines were not kept (the first %d are)", dropped, maxLogs)})
	}
	f.add(typ, v)
	f.mu.Lock()
	f.ended = true
	f.wake()
	f.mu.Unlock()
}

func (f *Feed) add(typ string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return // the event types above are plain strings and ints
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ended {
		return
	}
	f.events = append(f.events, event{typ: typ, data: data})
	f.wake()
}

// wake tells the readers that something changed; f.mu is held.
func (f *Feed) wake() {
	if f.changed != nil {
		close(f.changed)
	}
	f.changed = make(chan struct{})
}

// next is what a reader has still to send: the events from index from on,
// the progress when it changed since seq, whether the feed has ended, and
// the channel closed on the next change.
func (f *Feed) next(from, seq int) (evs []event, progress []byte, progressSeq int, ended bool, changed <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	evs = f.events[from:len(f.events):len(f.events)]
	if f.seq != seq {
		progress = f.progress
	}
	if f.changed == nil {
		f.changed = make(chan struct{})
	}
	return evs, progress, f.seq, f.ended, f.changed
}
