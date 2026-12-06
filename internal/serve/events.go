package serve

import (
	"bytes"
	"net/http"
	"time"
)

// The SSE stream of a scan: GET /api/v1/scans/{id}/events. The page reads
// it with fetch (EventSource cannot send the session header). The stream
// replays the scan's events from the start, then follows them, and ends
// after done or error.

const (
	// heartbeat: a comment sent when nothing else was, so the browser and
	// anything between see the stream is alive.
	heartbeat = 15 * time.Second
	// writeWait bounds each message: a reader that does not take one in
	// that time is dropped (the scan goes on; reconnecting replays).
	writeWait = 10 * time.Second
)

func (s *Server) scanEvents(w http.ResponseWriter, r *http.Request) {
	ls, _ := s.scans.get(r.PathValue("id"))
	if ls == nil {
		fail(w, http.StatusNotFound, "no such scan")
		return
	}
	rc := http.NewResponseController(w)
	send := func(b []byte) bool {
		if err := rc.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
			return false
		}
		if _, err := w.Write(b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if !send([]byte(": darb scan " + ls.id + "\n\n")) {
		return
	}
	beat := time.NewTicker(s.heartbeat)
	defer beat.Stop()
	var c cursor
	for {
		b, ended, changed := c.pending(ls.feed)
		if len(b) > 0 {
			if !send(b) {
				return
			}
			beat.Reset(s.heartbeat)
		}
		if ended {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-changed:
		case <-beat.C:
			if !send([]byte(": heartbeat\n\n")) {
				return
			}
		}
	}
}

// cursor is how far a reader has sent a feed: its events and its progress.
type cursor struct{ from, seq int }

// pending is what the reader has still to send, as frames (the latest
// progress first, then the events in order), whether the feed has ended,
// and the channel closed on its next change.
func (c *cursor) pending(f *Feed) (frames []byte, ended bool, changed <-chan struct{}) {
	evs, progress, seq, ended, changed := f.next(c.from, c.seq)
	var b bytes.Buffer
	if progress != nil {
		frame(&b, "progress", progress)
	}
	for i := range evs {
		frame(&b, evs[i].typ, evs[i].data)
	}
	c.from, c.seq = c.from+len(evs), seq
	return b.Bytes(), ended, changed
}

// frame writes one event: its type and its JSON data (one line: JSON has
// no raw newline).
func frame(b *bytes.Buffer, typ string, data []byte) {
	b.WriteString("event: ")
	b.WriteString(typ)
	b.WriteString("\ndata: ")
	b.Write(data)
	b.WriteString("\n\n")
}
