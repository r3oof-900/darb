// Package serve is `darb serve`: a local web interface to the same engine
// the command line runs. It listens on 127.0.0.1 only, on a port chosen
// by the system unless --port names one, and every API call needs a
// session that only the link the command prints can open. docs/SERVE.md
// is its threat model.
//
// Security, in the order a request meets it (security.go, session.go):
//
//   - Host must be 127.0.0.1:<port> or localhost:<port> (DNS rebinding);
//   - a request that changes something (any method but GET and HEAD) needs
//     the Origin of this server, Sec-Fetch-Site same-origin when sent, and
//     a POST a JSON body; there are no CORS headers;
//   - every API call but the session exchange needs the session cookie
//     (HttpOnly, SameSite=Strict) and the X-Darb-Session header: cookies
//     are not isolated by port, the page's sessionStorage is;
//   - every response carries a strict Content-Security-Policy and the
//     other security headers; a body is at most 1 MiB.
//
// The launch token (256 bits, crypto/rand) is printed in the link's
// fragment, never sent in a URL, used once and dead after ten minutes.
// Nothing is kept on disk but the launch file (launch.go), removed once the
// token is used and when the server stops.
package serve
