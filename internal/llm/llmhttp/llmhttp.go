// Package llmhttp holds the HTTP rules every LLM provider shares. The first:
// a provider never follows a redirect. Go's client re-sends custom headers
// (an API key in X-Api-Key, say) to the redirect's target, even on another
// host, and a 307 or 308 re-sends the body too; a provider's request goes
// to the address the user configured, or nowhere.
package llmhttp

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// ErrRedirect is the error of a request whose reply was a redirect.
var ErrRedirect = errors.New("the API answered with a redirect, which darb does not follow: the key and the request were sent to the configured address only")

// NoRedirects returns a copy of c (a new client when c is nil) that never
// follows a redirect: the request fails with an error that wraps
// ErrRedirect, before anything is sent to the redirect's target.
func NoRedirects(c *http.Client) *http.Client {
	out := &http.Client{}
	if c != nil {
		*out = *c // http.Client holds no lock: a copy reuses its settings.
	}
	out.CheckRedirect = refuse
	return out
}

func refuse(req *http.Request, _ []*http.Request) error {
	if req.Response != nil {
		return fmt.Errorf("%w (HTTP %d)", ErrRedirect, req.Response.StatusCode)
	}
	return ErrRedirect
}

// Refused is the redirect error inside err, without the request's URL, or
// nil when err is not a refused redirect.
func Refused(err error) error {
	if !errors.Is(err, ErrRedirect) {
		return nil
	}
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}
