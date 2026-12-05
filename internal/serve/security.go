package serve

import (
	"encoding/json"
	"mime"
	"net/http"
	"strconv"
)

// maxBody bounds every request body.
const maxBody = 1 << 20

// csp: everything from this server only; no inline script or style, no
// eval, no data: URLs, no framing.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// secure wraps every route: the security headers on every response (an
// error included), then the Host check, then, for a request that changes
// something, the Origin and JSON checks, then the body limit. There are
// no CORS headers, on any response.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w.Header())
		if !s.hostAllowed(r.Host) {
			fail(w, http.StatusMisdirectedRequest, "this server answers 127.0.0.1:"+strconv.Itoa(s.port)+" only")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.sameOrigin(r) {
				fail(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
			if r.Method == http.MethodPost && !isJSON(r.Header.Get("Content-Type")) {
				fail(w, http.StatusUnsupportedMediaType, "a POST body is application/json")
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r)
	})
}

func headers(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), payment=(), clipboard-read=()")
	h.Set("Cache-Control", "no-store")
}

// hostAllowed: the Host this server is reached at (a DNS name that
// resolves to 127.0.0.1 is not: DNS rebinding).
func (s *Server) hostAllowed(host string) bool {
	p := strconv.Itoa(s.port)
	return host == loopback+":"+p || host == "localhost:"+p
}

// sameOrigin: the request comes from this server's own page.
func (s *Server) sameOrigin(r *http.Request) bool {
	p := strconv.Itoa(s.port)
	o := r.Header.Get("Origin")
	if o != "http://"+loopback+":"+p && o != "http://localhost:"+p {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin"
}

func isJSON(contentType string) bool {
	t, _, err := mime.ParseMediaType(contentType)
	return err == nil && t == "application/json"
}

// fail writes an error as JSON: {"error": "..."}.
func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
