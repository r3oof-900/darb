package awslive

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// SDKOptions are the request settings of every client (item 16).
type SDKOptions struct {
	// AttemptTimeout bounds each HTTP attempt: one page, one retry
	// (--aws-call-timeout); default 30s.
	AttemptTimeout time.Duration
	// MaxAttempts is the attempts per request, the first included
	// (--aws-max-attempts); default 5.
	MaxAttempts int
	// MaxBackoff caps the wait between attempts; default 20s.
	MaxBackoff time.Duration
}

func (so SDKOptions) withDefaults() SDKOptions {
	so.AttemptTimeout = cmp.Or(so.AttemptTimeout, 30*time.Second)
	so.MaxAttempts = cmp.Or(so.MaxAttempts, 5)
	so.MaxBackoff = cmp.Or(so.MaxBackoff, 20*time.Second)
	return so
}

// LoadOptions are the configuration options that apply so: a per-attempt
// timeout on the HTTP client and the retryer.
func (so SDKOptions) LoadOptions() []func(*config.LoadOptions) error {
	so = so.withDefaults()
	return []func(*config.LoadOptions) error{
		config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(so.AttemptTimeout)),
		config.WithRetryer(func() aws.Retryer { return newRetryer(so) }),
	}
}

// newRetryer: the SDK's adaptive mode (it also rate-limits the client
// after throttling) with so's attempts and backoff. It retries only
// transient errors: throttling, 5xx, network errors and timed-out attempts
// (the SDK's own list). An access-denied or validation error is never
// retried, whatever the SDK's list says: it is recorded at once. No retry
// quota: a long throttled collection keeps retrying within MaxAttempts.
func newRetryer(so SDKOptions) aws.Retryer {
	return retry.NewAdaptiveMode(func(o *retry.AdaptiveModeOptions) {
		o.StandardOptions = append(o.StandardOptions, func(s *retry.StandardOptions) {
			s.MaxAttempts = so.MaxAttempts
			s.MaxBackoff = so.MaxBackoff
			s.RateLimiter = ratelimit.None
			s.Retryables = append([]retry.IsErrorRetryable{neverRetry{}}, s.Retryables...)
		})
	})
}

// neverRetry answers "no" for the errors a retry cannot change.
type neverRetry struct{}

func (neverRetry) IsErrorRetryable(err error) aws.Ternary {
	if isCode(err, slices.Concat(accessDeniedCodes(), validationCodes())...) {
		return aws.FalseTernary
	}
	return aws.UnknownTernary
}

func validationCodes() []string {
	return []string{"ValidationError", "ValidationException", "InvalidParameterValue", "InvalidParameterException", "InvalidInput", "MalformedPolicyDocument", "InvalidRequest"}
}

// LoadConfig loads the shared AWS configuration: the SDK's default chain
// (environment, shared config and credentials files, SSO, IMDS), with
// profile selecting a profile when set. Credentials are read by the SDK
// and never by darb, and are never logged. Requests use so (SDKOptions).
func LoadConfig(ctx context.Context, profile, region string, so SDKOptions) (aws.Config, error) {
	opts := so.LoadOptions()
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("%s: loading the AWS configuration: %w", Name, err)
	}
	return cfg, nil
}

// NewFactory makes SDK clients from cfg; a target with a role is reached
// with sts:AssumeRole (credentials cached and refreshed by the SDK).
// s3opts apply to every S3 client (the LocalStack test uses path-style
// addressing).
func NewFactory(cfg *aws.Config, s3opts ...func(*s3.Options)) Factory {
	return &sdkFactory{base: cfg.Copy(), s3opts: s3opts, creds: map[Target]aws.CredentialsProvider{}}
}

type sdkFactory struct {
	base   aws.Config
	s3opts []func(*s3.Options)
	mu     sync.Mutex
	creds  map[Target]aws.CredentialsProvider
}

func (f *sdkFactory) Clients(t Target, region string) *Clients {
	cfg := f.base.Copy()
	if region != "" {
		cfg.Region = region
	}
	if t.RoleARN != "" {
		cfg.Credentials = f.assumed(t)
	}
	return &Clients{
		STS: sts.NewFromConfig(cfg), IAM: iam.NewFromConfig(cfg), S3: s3.NewFromConfig(cfg, f.s3opts...), Control: s3control.NewFromConfig(cfg),
		KMS: kms.NewFromConfig(cfg), EKS: eks.NewFromConfig(cfg),
		Secrets: secretsmanager.NewFromConfig(cfg), SSM: ssm.NewFromConfig(cfg),
	}
}

func (f *sdkFactory) assumed(t Target) aws.CredentialsProvider {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p, ok := f.creds[t]; ok {
		return p
	}
	p := aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(f.base), t.RoleARN, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = "darb-read-only"
		if t.ExternalID != "" {
			o.ExternalID = aws.String(t.ExternalID)
		}
	}))
	f.creds[t] = p
	return p
}

// Keys are access keys typed into darb serve's page (no profile on the
// machine): held in that process's memory only, never written anywhere.
type Keys struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// LoadKeysConfig is LoadConfig with k as the only credentials: a static
// provider in this process. Neither the shared config nor the shared
// credentials file is read (empty lists, not the defaults), and the
// environment's keys are not used: the provider takes precedence.
func LoadKeysConfig(ctx context.Context, k *Keys, region string, so SDKOptions) (aws.Config, error) {
	creds := aws.Credentials{AccessKeyID: k.AccessKeyID, SecretAccessKey: k.SecretAccessKey, SessionToken: k.SessionToken, Source: "darb serve"}
	opts := append(so.LoadOptions(),
		config.WithSharedConfigFiles([]string{}),
		config.WithSharedCredentialsFiles([]string{}),
		config.WithCredentialsProvider(aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return creds, nil })),
	)
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("%s: the access keys: %w", Name, err)
	}
	return cfg, nil
}
