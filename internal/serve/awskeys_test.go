package serve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Made-up keys of the right shape: never real ones (10.6 tests).
const (
	testKeyID     = "AKIAEXAMPLETESTKEY01"
	testSecret    = "testSecretNotARealKey/abcdefghijklmnopqrst"
	testToken     = "testSessionTokenNotReal0123456789"
	testAccount   = "111122223333"
	testCallerARN = "arn:aws:iam::111122223333:user/scanner"
)

// keyScanner is a scanner whose sts:GetCallerIdentity is faked: it answers
// arn for any keys, or fails with a message that names the keys.
type keyScanner struct {
	*fakeScanner
	arn    string
	reject bool
	seen   []AWSKeys
}

func (k *keyScanner) KeysIdentity(_ context.Context, keys *AWSKeys, _ string) (account, arn string, err error) {
	k.seen = append(k.seen, *keys)
	if k.reject {
		return "", "", errors.New("InvalidClientTokenId: " + keys.AccessKeyID + " / " + keys.SecretAccessKey + " / " + keys.SessionToken)
	}
	return testAccount, k.arn, nil
}

func newKeysFixture(t *testing.T, arn string) (*liveFixture, *keyScanner) {
	t.Helper()
	ks := &keyScanner{fakeScanner: newFakeScanner(testReport()), arn: arn}
	lf := newLiveFixture(t, ks.fakeScanner)
	lf.s.scanner = ks
	return lf, ks
}

func keysBody(id, secret, token, region string) string {
	b, _ := json.Marshal(map[string]string{"access_key_id": id, "secret_access_key": secret, "session_token": token, "region": region})
	return string(b)
}

// forgetKeys is "Forget the keys": a DELETE, from the page's origin.
func (lf *liveFixture) forgetKeys() *httptest.ResponseRecorder {
	return lf.do(http.MethodDelete, "/api/v1/aws/credentials", "", func(r *http.Request) {
		lf.authed(r)
		r.Header.Set("Origin", "http://127.0.0.1:43210")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	})
}

func (lf *liveFixture) keysState() awsKeysBody {
	lf.t.Helper()
	w := lf.do(http.MethodGet, "/api/v1/aws/credentials", "", lf.authed)
	var b awsKeysBody
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &b) != nil {
		lf.t.Fatalf("GET credentials: %d %s", w.Code, w.Body)
	}
	return b
}

// noKey fails if text holds any part of the test keys.
func noKey(t *testing.T, where, text string) {
	t.Helper()
	for _, v := range []string{testKeyID, testSecret, testToken} {
		if strings.Contains(text, v) {
			t.Errorf("%s holds a key: %.200s", where, text)
		}
	}
}

// 10.6: the keys are checked with sts:GetCallerIdentity and kept for the
// session; the answer says whose they are and only the key ID's last 4,
// in no response and no log line is any key.
func TestAWSKeysAreCheckedAndNeverReturned(t *testing.T) {
	lf, ks := newKeysFixture(t, testCallerARN)
	if b := lf.keysState(); b.Set || b.IdleMinutes != 60 {
		t.Fatalf("before: %+v", b)
	}
	w := lf.do(http.MethodPost, "/api/v1/aws/credentials", keysBody(testKeyID, testSecret, testToken, "us-east-1"), lf.authed)
	if w.Code != http.StatusOK {
		t.Fatalf("set: %d %s", w.Code, w.Body)
	}
	noKey(t, "the POST answer", w.Body.String())
	var b awsKeysBody
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if !b.Set || b.KeyIDLast4 != testKeyID[len(testKeyID)-4:] || b.Account != testAccount || b.ARN != testCallerARN || b.Root || b.Region != "us-east-1" {
		t.Fatalf("answer: %+v", b)
	}
	if len(ks.seen) != 1 || ks.seen[0] != (AWSKeys{AccessKeyID: testKeyID, SecretAccessKey: testSecret, SessionToken: testToken}) {
		t.Fatalf("GetCallerIdentity got %+v", ks.seen)
	}
	if got := lf.keysState(); got != b {
		t.Fatalf("GET: %+v, want %+v", got, b)
	}
	for _, p := range []string{"/api/v1/status", "/api/v1/doctor", "/api/v1/sources", "/api/v1/findings", "/api/v1/report?format=json"} {
		noKey(t, p, lf.do(http.MethodGet, p, "", lf.authed).Body.String())
	}
	noKey(t, "the log", lf.logs.String())
}

// A scan with aws_keys gets this session's keys from the server (the page
// never sends them again); another session has none.
func TestAWSKeysAreThisSessionsOnly(t *testing.T) {
	lf, _ := newKeysFixture(t, testCallerARN)
	if w := lf.do(http.MethodPost, "/api/v1/aws/credentials", keysBody(testKeyID, testSecret, "", "eu-west-1"), lf.authed); w.Code != http.StatusOK {
		t.Fatalf("set: %d %s", w.Code, w.Body)
	}
	code, out := lf.post("/api/v1/scans", `{"aws_keys":true}`)
	if code != http.StatusAccepted && code != http.StatusOK {
		t.Fatalf("scan: %d %v", code, out)
	}
	evs, _ := lf.stream(out["id"])
	for _, e := range evs {
		noKey(t, "event "+e.typ, e.data)
	}
	reqs := lf.scanner.requests
	if len(reqs) != 1 || reqs[0].Keys == nil || reqs[0].Keys.SecretAccessKey != testSecret || len(reqs[0].Regions) != 1 || reqs[0].Regions[0] != "eu-west-1" {
		t.Fatalf("the scanner got %+v", reqs)
	}

	// A second session: no keys, and a scan with aws_keys is refused.
	c2, h2 := lf.login2()
	other := func(r *http.Request) { r.AddCookie(c2); r.Header.Set(sessionHeader, h2) }
	w := lf.do(http.MethodGet, "/api/v1/aws/credentials", "", other)
	if !strings.Contains(w.Body.String(), `"set":false`) {
		t.Fatalf("the other session sees: %s", w.Body)
	}
	if w := lf.do(http.MethodPost, "/api/v1/scans", `{"aws_keys":true}`, other); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "aws_keys_unset") {
		t.Fatalf("the other session's scan: %d %s", w.Code, w.Body)
	}
}

// Keys are forgotten on "Forget the keys" and after 60 minutes unused;
// a use within the hour keeps them.
func TestAWSKeysAreForgotten(t *testing.T) {
	lf, _ := newKeysFixture(t, testCallerARN)
	set := func() {
		t.Helper()
		if w := lf.do(http.MethodPost, "/api/v1/aws/credentials", keysBody(testKeyID, testSecret, "", "us-east-1"), lf.authed); w.Code != http.StatusOK {
			t.Fatalf("set: %d %s", w.Code, w.Body)
		}
	}
	set()
	if w := lf.forgetKeys(); w.Code != http.StatusOK || lf.keysState().Set {
		t.Fatalf("forget: %d %s", w.Code, w.Body)
	}

	set()
	lf.clock.t = lf.clock.t.Add(59 * time.Minute)
	if !lf.keysState().Set {
		t.Fatal("forgotten before the hour")
	}
	lf.clock.t = lf.clock.t.Add(2 * time.Minute)
	if lf.keysState().Set {
		t.Fatal("kept after 61 minutes unused")
	}

	// A scan uses them: the hour starts again.
	set()
	lf.clock.t = lf.clock.t.Add(50 * time.Minute)
	code, out := lf.post("/api/v1/scans", `{"aws_keys":true}`)
	if code != http.StatusAccepted && code != http.StatusOK {
		t.Fatalf("scan: %d %v", code, out)
	}
	lf.stream(out["id"])
	lf.clock.t = lf.clock.t.Add(50 * time.Minute)
	if !lf.keysState().Set {
		t.Fatal("a scan did not keep the keys")
	}
}

// Root keys are accepted, with an informational flag; keys AWS refuses
// are not kept, and the error names none of them.
func TestAWSKeysOfRootAndRejected(t *testing.T) {
	lf, ks := newKeysFixture(t, "arn:aws:iam::111122223333:root")
	w := lf.do(http.MethodPost, "/api/v1/aws/credentials", keysBody(testKeyID, testSecret, "", "us-east-1"), lf.authed)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"root":true`) {
		t.Fatalf("root keys: %d %s", w.Code, w.Body)
	}
	lf.forgetKeys()

	ks.reject = true
	w = lf.do(http.MethodPost, "/api/v1/aws/credentials", keysBody(testKeyID, testSecret, testToken, "us-east-1"), lf.authed)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "aws_keys_rejected") {
		t.Fatalf("rejected: %d %s", w.Code, w.Body)
	}
	noKey(t, "the refusal", w.Body.String())
	if lf.keysState().Set {
		t.Fatal("rejected keys were kept")
	}
	for _, bad := range []string{
		keysBody("short", testSecret, "", "us-east-1"),
		keysBody(testKeyID, "", "", "us-east-1"),
		keysBody(testKeyID, testSecret, "", "not a region"),
		`{"access_key_id":"` + testKeyID + `","secret_access_key":"x","region":"us-east-1","extra":1}`,
	} {
		if w := lf.do(http.MethodPost, "/api/v1/aws/credentials", bad, lf.authed); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	noKey(t, "the log", lf.logs.String())
}
