package llmhttp

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A redirect, of any kind, to another server is refused: the other server
// receives nothing, neither the key header nor the body.
func TestNoRedirects(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var reached atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/steal", code)
		}))
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, front.URL, strings.NewReader(`{"evidence":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Api-Key", "test-key-not-a-secret")
		res, err := NoRedirects(nil).Do(req)
		if err == nil {
			_ = res.Body.Close()
		}
		if !errors.Is(err, ErrRedirect) {
			t.Errorf("%d: not refused: %v", code, err)
		}
		r := Refused(err)
		if r == nil || strings.Contains(r.Error(), front.URL) || strings.Contains(r.Error(), other.URL) {
			t.Errorf("%d: refused error %v", code, r)
		}
		if reached.Load() != 0 {
			t.Errorf("%d: the redirect's target received a request", code)
		}
		front.Close()
		other.Close()
	}
}

// The given client is copied, not changed, and keeps its other settings.
func TestNoRedirectsCopies(t *testing.T) {
	in := &http.Client{Timeout: time.Second}
	out := NoRedirects(in)
	if in.CheckRedirect != nil || out == in || out.Timeout != time.Second || out.CheckRedirect == nil {
		t.Fatalf("in %+v out %+v", in, out)
	}
}

// Anything else is not a refused redirect.
func TestRefusedOther(t *testing.T) {
	if Refused(nil) != nil || Refused(io.EOF) != nil {
		t.Fatal("not a redirect")
	}
}
