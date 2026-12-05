package serve

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	// launchTTL: a launch token not used within it is dead.
	launchTTL = 10 * time.Minute
	// maxFailures: wrong tokens before the launch token is dropped (it has
	// 256 bits; this stops a process from trying anyway).
	maxFailures = 20
	// sessionHeader carries a session's second secret: the page keeps it
	// in sessionStorage, which is per origin (the port included) and per
	// tab. A cookie alone is not enough: cookies are not isolated by port,
	// so another server on 127.0.0.1 would receive it.
	sessionHeader = "X-Darb-Session"
	// tokenBytes: 256 bits for every secret.
	tokenBytes = 32
)

// sessions holds the launch token and the open sessions, in memory only.
type sessions struct {
	mu       sync.Mutex
	now      func() time.Time
	launch   string // "" once used, expired or dropped
	issued   time.Time
	failures int
	active   map[string]string // cookie value -> header secret
	// used is called once the launch token is exchanged (the launch file
	// goes).
	used func()
}

func newSessions(now func() time.Time, used func()) *sessions {
	return &sessions{now: now, active: map[string]string{}, used: used}
}

func secret() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("serve: random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// newLaunch makes the launch token the link carries, replacing any other.
func (s *sessions) newLaunch() (string, error) {
	t, err := secret()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.launch, s.issued, s.failures = t, s.now(), 0
	return t, nil
}

// exchange trades the launch token, once, for a session: a cookie value
// and a header secret.
func (s *sessions) exchange(token string) (cookie, header string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.launch == "" || s.now().Sub(s.issued) > launchTTL {
		s.launch = ""
		return "", "", false
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(s.launch)) != 1 {
		s.failures++
		if s.failures >= maxFailures {
			s.launch = ""
		}
		return "", "", false
	}
	s.launch = ""
	c, err := secret()
	if err != nil {
		return "", "", false
	}
	h, err := secret()
	if err != nil {
		return "", "", false
	}
	s.active[c] = h
	if s.used != nil {
		s.used()
	}
	return c, h, true
}

// valid: the cookie names an open session and the header is its secret.
func (s *sessions) valid(cookie, header string) bool {
	s.mu.Lock()
	want, ok := s.active[cookie]
	s.mu.Unlock()
	return ok && header != "" && subtle.ConstantTimeCompare([]byte(header), []byte(want)) == 1
}

// cookieName: one per port, so two servers do not overwrite each other.
func (s *Server) cookieName() string { return "darb_session_" + strconv.Itoa(s.port) }

// exchangeToken: POST /api/v1/session {"token": "..."} -> the session
// cookie and {"session": "<header secret>"}.
func (s *Server) exchangeToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		fail(w, http.StatusBadRequest, "the body is {\"token\": \"...\"}")
		return
	}
	cookie, header, ok := s.sessions.exchange(body.Token)
	if !ok {
		fail(w, http.StatusUnauthorized, "this link was already used, has expired, or is wrong: restart darb serve for a new one")
		return
	}
	// No Secure: the server speaks plain HTTP on 127.0.0.1, where not every
	// browser keeps a Secure cookie; the header secret is what binds the
	// session to this page (sessionHeader).
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: see above
		Name: s.cookieName(), Value: cookie, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]string{"session": header})
}

// authed lets a request through only with a valid session: the cookie and
// the header secret together.
func (s *Server) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(s.cookieName())
		if err != nil || !s.sessions.valid(c.Value, r.Header.Get(sessionHeader)) {
			fail(w, http.StatusUnauthorized, "no session: open the link darb serve printed")
			return
		}
		h(w, r)
	}
}
