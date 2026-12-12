package serve

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// AWS access keys typed into the page (Phase 10.6), for a machine with no
// AWS profile: POST /api/v1/aws/credentials. They are kept in this
// process's memory only, bound to the session that sent them, and given
// to the AWS SDK as a static provider in this process; never written to
// the environment, a file, ~/.aws, a log, an error or a report, and never
// sent back: the page reads only that keys are set, the last four
// characters of the access key ID, and the account and ARN
// sts:GetCallerIdentity returned. They are forgotten on DELETE, when the
// server stops, and after keyIdle without use.

// AWSKeys are the keys of one session.
type AWSKeys struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// KeyChecker is the scanner's sts:GetCallerIdentity with keys.
type KeyChecker interface {
	KeysIdentity(ctx context.Context, k *AWSKeys, region string) (account, arn string, err error)
}

// keyIdle: keys unused this long are forgotten.
const keyIdle = 60 * time.Minute

type sessionKeys struct {
	keys     AWSKeys
	region   string
	account  string
	arn      string
	lastUsed time.Time
}

// awsKeys holds each session's keys.
type awsKeys struct {
	mu  sync.Mutex
	by  map[string]*sessionKeys
	now func() time.Time
}

// get: the session's keys, if set and used within keyIdle (forgotten
// otherwise); use marks them used.
func (a *awsKeys) get(sess string, use bool) *sessionKeys {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expire()
	k := a.by[sess]
	if k != nil && use {
		k.lastUsed = a.now()
	}
	return k
}

// expire forgets the keys idle too long; a.mu is held.
func (a *awsKeys) expire() {
	for s, k := range a.by {
		if a.now().Sub(k.lastUsed) > keyIdle {
			delete(a.by, s)
		}
	}
}

func (a *awsKeys) set(sess string, k *sessionKeys) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.by == nil {
		a.by = map[string]*sessionKeys{}
	}
	k.lastUsed = a.now()
	a.by[sess] = k
}

func (a *awsKeys) forget(sess string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.by, sess)
}

// janitor forgets idle keys every minute until ctx is done, then all.
func (a *awsKeys) janitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			a.mu.Lock()
			a.by = nil
			a.mu.Unlock()
			return
		case <-t.C:
			a.mu.Lock()
			a.expire()
			a.mu.Unlock()
		}
	}
}

// awsKeysIn is POST /api/v1/aws/credentials' body.
type awsKeysIn struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	Region          string `json:"region"`
}

// awsKeysBody is what the page reads about the keys: never a key.
type awsKeysBody struct {
	Set bool `json:"set"`
	// KeyIDLast4: the last four characters of the access key ID.
	KeyIDLast4 string `json:"key_id_last4,omitempty"`
	Region     string `json:"region,omitempty"`
	Account    string `json:"account,omitempty"`
	ARN        string `json:"arn,omitempty"`
	// Root: the ARN is the account's root user. Informational: a scan
	// calls the same read-only APIs whatever the keys may do.
	Root bool `json:"root,omitempty"`
	// IdleMinutes: how long unused keys are kept.
	IdleMinutes int `json:"idle_minutes"`
}

func bodyOf(k *sessionKeys) awsKeysBody {
	b := awsKeysBody{IdleMinutes: int(keyIdle / time.Minute)}
	if k == nil {
		return b
	}
	id := k.keys.AccessKeyID
	b.Set, b.KeyIDLast4, b.Region, b.Account, b.ARN = true, id[len(id)-4:], k.region, k.account, k.arn
	b.Root = strings.HasSuffix(k.arn, ":root")
	return b
}

var (
	keyIDPattern  = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	regionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)
)

// awsKeysStatus is GET /api/v1/aws/credentials: the state only.
func (s *Server) awsKeysStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, bodyOf(s.keys.get(s.sessionID(r), false)))
}

// awsKeysSet is POST /api/v1/aws/credentials: the keys are checked with
// sts:GetCallerIdentity, then kept for this session. Any keys are
// accepted, a root user's too; the answer says whose they are.
func (s *Server) awsKeysSet(w http.ResponseWriter, r *http.Request) {
	kc, ok := s.scanner.(KeyChecker)
	if !ok {
		failCode(w, http.StatusNotFound, "aws_keys_off", "live scans are not available")
		return
	}
	var in awsKeysIn
	if !decodeStrict(r, &in) {
		failCode(w, http.StatusBadRequest, "aws_keys_bad", `the body is {"access_key_id", "secret_access_key", "session_token" (optional), "region"}`)
		return
	}
	in.AccessKeyID, in.Region = strings.TrimSpace(in.AccessKeyID), strings.TrimSpace(in.Region)
	switch {
	case !keyIDPattern.MatchString(in.AccessKeyID):
		failCode(w, http.StatusBadRequest, "aws_keys_bad", "the access key ID is 16 to 128 capital letters and digits")
		return
	case in.SecretAccessKey == "" || len(in.SecretAccessKey) > 256 || len(in.SessionToken) > 8192:
		failCode(w, http.StatusBadRequest, "aws_keys_bad", "the secret access key is required (and the session token at most 8 KiB)")
		return
	case !regionPattern.MatchString(in.Region):
		failCode(w, http.StatusBadRequest, "aws_keys_bad", "the region is a region name, like us-east-1")
		return
	}
	k := &sessionKeys{keys: AWSKeys{AccessKeyID: in.AccessKeyID, SecretAccessKey: in.SecretAccessKey, SessionToken: in.SessionToken}, region: in.Region}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	account, arn, err := kc.KeysIdentity(ctx, &k.keys, in.Region)
	if err != nil {
		failCode(w, http.StatusBadRequest, "aws_keys_rejected", "AWS did not accept these keys (sts:GetCallerIdentity): "+scrubKeys(clean(err.Error()), &k.keys))
		return
	}
	k.account, k.arn = account, arn
	s.keys.set(s.sessionID(r), k)
	writeJSON(w, http.StatusOK, bodyOf(k))
}

// awsKeysForget is DELETE /api/v1/aws/credentials.
func (s *Server) awsKeysForget(w http.ResponseWriter, r *http.Request) {
	s.keys.forget(s.sessionID(r))
	writeJSON(w, http.StatusOK, bodyOf(nil))
}

// scrubKeys removes the keys from a message (an SDK error should name
// none; this makes sure).
func scrubKeys(msg string, k *AWSKeys) string {
	for _, v := range []string{k.SecretAccessKey, k.SessionToken, k.AccessKeyID} {
		if len(v) >= 4 {
			msg = strings.ReplaceAll(msg, v, "[key]")
		}
	}
	return msg
}
