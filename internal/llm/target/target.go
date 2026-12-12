// Package target holds the rules for where an LLM request may go and which
// environment variable may hold its key. darb.yaml, the command line and
// darb serve's settings all pass through it, so one rule decides: a model
// on this machine (the host is literally 127.0.0.1, localhost or ::1) may
// be reached over http and needs no key; any other host needs https. No
// error repeats the address it rejects (it could hold a credential).
package target

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Providers.
const (
	Anthropic        = "anthropic"
	OpenAICompatible = "openai-compatible"
)

// Providers are the known providers, in the order flags list them.
func Providers() []string { return []string{Anthropic, OpenAICompatible} }

// Default key variables.
const (
	AnthropicKeyEnv  = "ANTHROPIC_API_KEY"
	CompatibleKeyEnv = "DARB_LLM_API_KEY"
)

// DefaultKeyEnv is the variable a provider's key is read from unless
// another is named.
func DefaultKeyEnv(provider string) string {
	if provider == OpenAICompatible {
		return CompatibleKeyEnv
	}
	return AnthropicKeyEnv
}

// Endpoint is a checked base URL.
type Endpoint struct {
	URL   string // without a trailing slash
	Host  string // host[:port], for messages
	Local bool   // the host is 127.0.0.1, localhost or ::1
}

// LocalHost reports whether a host name (no port) is this machine, by its
// literal name only: a name that resolves to it does not count.
func LocalHost(h string) bool {
	switch strings.ToLower(h) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

// ParseURL checks a base URL: http or https, a host, no user or password,
// no query or fragment, and https unless the host is local.
func ParseURL(raw string) (Endpoint, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	switch {
	case raw == "":
		return Endpoint{}, errors.New("the base URL is empty")
	case err != nil:
		return Endpoint{}, errors.New("the base URL is not a URL")
	case u.Scheme != "http" && u.Scheme != "https":
		return Endpoint{}, errors.New("the base URL must start with https:// (or http:// for a model on this machine)")
	case u.Hostname() == "":
		return Endpoint{}, errors.New("the base URL has no host")
	case u.User != nil:
		return Endpoint{}, errors.New("the base URL must not contain a user or a password: put the key in an environment variable")
	case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return Endpoint{}, errors.New("the base URL must not have a query or a fragment")
	}
	local := LocalHost(u.Hostname())
	if u.Scheme == "http" && !local {
		return Endpoint{}, errors.New("the base URL must use https: http is allowed only for a model on this machine (127.0.0.1, localhost or ::1)")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return Endpoint{URL: u.String(), Host: u.Host, Local: local}, nil
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// CheckKeyEnv checks the name of the variable that holds a key. The error
// never repeats the name: a key put there by mistake stays unprinted.
func CheckKeyEnv(name string) error {
	if !envName.MatchString(name) {
		return errors.New("the key variable must be the name of an environment variable (letters, digits and _), not the key itself")
	}
	if strings.HasPrefix(strings.ToUpper(name), "AWS_") {
		return errors.New("the key variable must not be an AWS variable: darb's AWS credentials are never sent to an LLM")
	}
	return nil
}
