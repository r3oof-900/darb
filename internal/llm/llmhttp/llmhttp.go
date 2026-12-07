// Package llmhttp holds the HTTP rules every LLM provider shares: a
// provider never follows a redirect; a reply is read up to a cap; a
// connection error, a 429 or a 5xx is retried a few times; no error
// carries the URL, a header or the key.
//
// On redirects: Go's client re-sends custom headers (an API key in
// X-Api-Key, say) to the redirect's target, even on another host, and a
// 307 or 308 re-sends the body too; a provider's request goes to the
// address the user configured, or nowhere.
package llmhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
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

// Reply is what the API answered: any status, the body read up to the cap.
type Reply struct {
	Status int
	Body   []byte
}

// Policy bounds one exchange.
type Policy struct {
	MaxRetries  int   // further attempts after a connection error, a 429 or a 5xx
	MaxResponse int64 // a longer reply is an error
}

// retryable marks an outcome worth another attempt; wait is the server's
// Retry-After, if it gave one.
type retryable struct {
	err   error
	reply *Reply
	wait  time.Duration
}

func (e *retryable) Error() string { return e.err.Error() }

// Post sends body to addr with the headers, retrying a connection error, a
// 429 or a 5xx with a doubling backoff (or the server's Retry-After, at
// most 30 s) while ctx allows. The last reply is returned whatever its
// status. A redirect is refused (c should come from NoRedirects) and not
// retried. No error contains the URL or a header.
func Post(ctx context.Context, c *http.Client, addr string, header http.Header, body []byte, p Policy) (*Reply, error) {
	backoff := 500 * time.Millisecond
	for attempt := 0; ; attempt++ {
		reply, err := post(ctx, c, addr, header, body, p.MaxResponse)
		var retry *retryable
		if !errors.As(err, &retry) {
			return reply, err
		}
		if attempt >= p.MaxRetries {
			if retry.reply != nil {
				return retry.reply, nil
			}
			return nil, retry.err
		}
		wait := backoff
		if retry.wait > 0 {
			wait = min(retry.wait, 30*time.Second)
		}
		backoff *= 2
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func post(ctx context.Context, c *http.Client, addr string, header http.Header, body []byte, maxResponse int64) (*Reply, error) {
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("the request could not be made")
	}
	for k, v := range header {
		hr.Header[k] = v
	}
	res, err := c.Do(hr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if r := Refused(err); r != nil {
			return nil, r
		}
		// The key is a header, never part of an error.
		return nil, &retryable{err: errors.New("the request did not reach the API")}
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	switch {
	case err != nil:
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &retryable{err: errors.New("the reply was not read")}
	case int64(len(data)) > maxResponse:
		return nil, fmt.Errorf("the reply is larger than %d bytes", maxResponse)
	}
	reply := &Reply{Status: res.StatusCode, Body: data}
	if res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
		return nil, &retryable{err: fmt.Errorf("HTTP %d", res.StatusCode), reply: reply, wait: retryAfter(res.Header.Get("Retry-After"))}
	}
	return reply, nil
}

// retryAfter reads a Retry-After in seconds (0 when absent or not seconds).
func retryAfter(v string) time.Duration {
	s, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || s < 0 {
		return 0
	}
	return time.Duration(s) * time.Second
}

// maxServerText bounds what an error repeats of a server's message.
const maxServerText = 300

// ServerText makes a server's error message fit for an error: the key
// removed wherever it appears, control characters dropped, the length
// capped. A server may repeat what it was sent; darb does not.
func ServerText(s, key string) string {
	if key != "" {
		s = strings.ReplaceAll(s, key, "[key]")
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxServerText {
		s = string(r[:maxServerText]) + "…"
	}
	return strings.TrimSpace(s)
}
