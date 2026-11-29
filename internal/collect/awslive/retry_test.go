package awslive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/r3oof-900/darb/internal/collect/awsraw"
)

// The retry settings (item 16) are the SDK's, so they are tested on a real
// SDK client against a fake endpoint: the in-memory awsfake clients have no
// HTTP layer and no retryer.

const identity = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<GetCallerIdentityResult><Arn>arn:aws:iam::111122223333:user/t</Arn><UserId>AIDAEXAMPLE</UserId><Account>111122223333</Account></GetCallerIdentityResult>
<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetCallerIdentityResponse>`

func stsError(code string) string {
	return `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>` + code +
		`</Code><Message>m</Message></Error><RequestId>r</RequestId></ErrorResponse>`
}

// answer is the fake endpoint's reply to the n-th request (from 1).
type answer func(w http.ResponseWriter, r *http.Request, n int32)

func slowFor(k int32, answerAfter answer) answer {
	return func(w http.ResponseWriter, r *http.Request, n int32) {
		if n <= k {
			select {
			case <-time.After(time.Second):
			case <-r.Context().Done():
				return
			}
		}
		answerAfter(w, r, n)
	}
}

func status(code int, body string) answer {
	return func(w http.ResponseWriter, _ *http.Request, _ int32) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}
}

// dropped closes the connection without an answer: a network error.
func dropped(w http.ResponseWriter, _ *http.Request, _ int32) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	conn, _, err := hj.Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func TestRetryOnlyTransientErrors(t *testing.T) {
	t.Parallel()
	const attempts = 3
	for name, tc := range map[string]struct {
		answer   answer
		requests int32
		status   string
	}{
		"slow attempts, then an answer": {slowFor(2, status(200, identity)), 3, awsraw.StatusOK},
		"every attempt slow":            {slowFor(attempts, status(200, identity)), attempts, awsraw.StatusTimeout},
		"throttling":                    {status(400, stsError("Throttling")), attempts, awsraw.StatusThrottling},
		"5xx":                           {status(503, stsError("ServiceUnavailable")), attempts, awsraw.StatusError},
		"network error":                 {dropped, attempts, awsraw.StatusError},
		"access denied: never retried":  {status(403, stsError("AccessDenied")), 1, awsraw.StatusAccessDenied},
		"validation: never retried":     {status(400, stsError("ValidationError")), 1, awsraw.StatusError},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tc.answer(w, r, n.Add(1))
			}))
			defer srv.Close()
			so := SDKOptions{AttemptTimeout: 200 * time.Millisecond, MaxAttempts: attempts, MaxBackoff: 10 * time.Millisecond}
			opts := append(so.LoadOptions(),
				config.WithRegion("eu-west-1"), config.WithBaseEndpoint(srv.URL),
				config.WithSharedConfigFiles([]string{}), config.WithSharedCredentialsFiles([]string{}),
				config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", "")))
			cfg, err := config.LoadDefaultConfig(context.Background(), opts...)
			if err != nil {
				t.Fatal(err)
			}
			out, err := sts.NewFromConfig(cfg).GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
			got, detail := classify(err)
			if got != tc.status || n.Load() != tc.requests {
				t.Fatalf("status %s (%s), %d requests; want %s, %d", got, detail, n.Load(), tc.status, tc.requests)
			}
			if got == awsraw.StatusOK && aws.ToString(out.Account) != "111122223333" {
				t.Fatalf("account %v", out.Account)
			}
		})
	}
}
