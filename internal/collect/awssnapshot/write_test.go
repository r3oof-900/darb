package awssnapshot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/collect"
	"github.com/r3oof-900/darb/internal/collect/awsraw"
	"github.com/r3oof-900/darb/internal/coverage"
	"github.com/r3oof-900/darb/internal/safeio"
)

func ptr[T any](v T) *T { return &v }

// sample has every field the layout stores, names that need escaping, and
// failed calls whose resources must read back as unknown.
func sample() *awsraw.Snapshot {
	const acct = "111122223333"
	return &awsraw.Snapshot{Accounts: []*awsraw.Account{{
		ID: acct, Partition: "aws",
		PublicAccessBlock: &awsraw.PublicAccessBlock{RestrictPublicBuckets: true, BlockPublicAcls: true},
		Auth: &awsraw.AuthorizationDetails{
			RoleDetailList: []awsraw.RoleDetail{{
				RoleName: "app", Arn: "arn:aws:iam::" + acct + ":role/app",
				AssumeRolePolicyDocument: json.RawMessage(`"%7B%7D"`),
				RolePolicyList:           []awsraw.InlinePolicy{{PolicyName: "p", PolicyDocument: json.RawMessage(`"%7B%7D"`)}},
				AttachedManagedPolicies:  []awsraw.AttachedPolicy{{PolicyName: "ReadOnlyAccess", PolicyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess"}},
				PermissionsBoundary:      &awsraw.Boundary{PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: "arn:aws:iam::" + acct + ":policy/b"},
				Tags:                     []awsraw.Tag{{Key: "team", Value: "x"}},
			}},
			UserDetailList:  []awsraw.UserDetail{},
			GroupDetailList: []awsraw.GroupDetail{},
			Policies:        []awsraw.ManagedPolicy{},
		},
		Keys: []*awsraw.Key{
			{Region: "eu-west-1", Metadata: awsraw.KeyMetadata{KeyID: "aws1", Arn: "arn:aws:kms:eu-west-1:" + acct + ":key/aws1", KeyManager: "AWS", KeyState: "Enabled"}, Policy: "{}"},
			{
				Region: "eu-west-1", Metadata: awsraw.KeyMetadata{KeyID: "k1", Arn: "arn:aws:kms:eu-west-1:" + acct + ":key/k1", KeyManager: "CUSTOMER", KeyState: "Enabled"},
				RotationEnabled: ptr(false), Tags: []awsraw.Tag{{Key: "data-classification", Value: "pii"}},
			},
		},
		Aliases: []awsraw.Alias{{Region: "eu-west-1", AliasName: "alias/aws/ssm", AliasArn: "arn:aws:kms:eu-west-1:" + acct + ":alias/aws/ssm", TargetKeyID: "aws1"}},
		Buckets: []*awsraw.Bucket{
			{Name: "logs", Region: "us-east-1", PolicyFailed: true, PublicAccessBlock: &awsraw.PublicAccessBlock{}, Tags: []awsraw.Tag{}},
			{
				Name: "pii.data", Region: "eu-west-1", Policy: `{"Version":"2012-10-17"}`,
				Encryption:        &awsraw.Encryption{SSEAlgorithm: "aws:kms", KMSMasterKeyID: "k1", BucketKeyEnabled: ptr(true)},
				PublicAccessBlock: &awsraw.PublicAccessBlock{RestrictPublicBuckets: true, BlockPublicPolicy: true},
				Tags:              []awsraw.Tag{{Key: "a", Value: "b"}},
			},
		},
		Clusters: []*awsraw.Cluster{{
			Region: "eu-west-1", Name: "Prod", Arn: "arn:aws:eks:eu-west-1:" + acct + ":cluster/Prod", OIDCIssuer: "https://oidc.example/id/X",
			PodIdentity: []awsraw.PodIdentityAssociation{{
				ClusterName: "Prod", Namespace: "payments", ServiceAccount: "api", RoleArn: "arn:aws:iam::" + acct + ":role/app",
				AssociationArn: "arn:aws:eks:eu-west-1:" + acct + ":podidentityassociation/Prod/a-1", DisableSessionTags: ptr(false),
			}},
		}},
		Secrets: []*awsraw.Secret{
			{Region: "eu-west-1", ARN: "arn:aws:secretsmanager:eu-west-1:" + acct + ":secret:db/Password-a1", Name: "db/Password", KMSKeyID: "k1", Policy: `{"Version":"2012-10-17"}`, Tags: []awsraw.Tag{}},
			{Region: "eu-west-1", ARN: "arn:aws:secretsmanager:eu-west-1:" + acct + ":secret:db/password-b2", Name: "db/password", PolicyFailed: true, Tags: []awsraw.Tag{{Key: "k", Value: "v"}}},
		},
		Params: []*awsraw.Parameter{
			{Region: "eu-west-1", Name: "/app/db", ARN: "arn:aws:ssm:eu-west-1:" + acct + ":parameter/app/db", Type: "SecureString", KeyID: "alias/aws/ssm", Tier: "Advanced", Policies: []string{`{"Version":"2012-10-17"}`}, Tags: []awsraw.Tag{}},
			{Region: "eu-west-1", Name: "/app/url", ARN: "arn:aws:ssm:eu-west-1:" + acct + ":parameter/app/url", Type: "String", Tier: "Standard"},
		},
		Calls: []awsraw.Call{
			{Service: "s3", Region: "us-east-1", API: "GetBucketPolicy", Target: "logs", Status: awsraw.StatusAccessDenied, Error: "AccessDenied: no"},
			{Service: "secretsmanager", Region: "eu-west-1", API: "GetResourcePolicy", Target: "arn:aws:secretsmanager:eu-west-1:" + acct + ":secret:db/password-b2", Status: awsraw.StatusThrottling},
			{Service: "sts", API: "GetCallerIdentity", Status: awsraw.StatusOK},
		},
	}}}
}

func TestWriteThenCollectRoundTrips(t *testing.T) {
	root := t.TempDir()
	in := sample()
	if err := Write(context.Background(), filepath.Join(root, "bundle"), in, false); err != nil {
		t.Fatal(err)
	}
	rec := &coverage.Recorder{}
	out, err := Collect(context.Background(), &collect.Input{Root: root, Path: "bundle", Limits: safeio.DefaultLimits()}, rec)
	if err != nil {
		t.Fatal(err)
	}
	// The two failed calls are the only gaps: every written file is read.
	if rec.Len() != 2 || rec.Count(coverage.KindAccessDenied) != 1 || rec.Count(coverage.KindThrottled) != 1 {
		t.Fatalf("gaps %+v", rec.Gaps())
	}
	if !reflect.DeepEqual(in, out) {
		a, b := in.Accounts[0], out.Accounts[0]
		for name, pair := range map[string][2]any{
			"auth": {a.Auth, b.Auth}, "keys": {a.Keys, b.Keys}, "aliases": {a.Aliases, b.Aliases}, "buckets": {a.Buckets, b.Buckets},
			"clusters": {a.Clusters, b.Clusters}, "secrets": {a.Secrets, b.Secrets}, "params": {a.Params, b.Params}, "calls": {a.Calls, b.Calls},
		} {
			if !reflect.DeepEqual(pair[0], pair[1]) {
				x, _ := json.Marshal(pair[0])
				y, _ := json.Marshal(pair[1])
				t.Errorf("%s:\n wrote %s\n read  %s", name, x, y)
			}
		}
		t.FailNow()
	}
}

func TestWriteIsDeterministic(t *testing.T) {
	root := t.TempDir()
	read := func(dir string) map[string]string {
		files := map[string]string{}
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, rerr := os.ReadFile(p) //nolint:gosec // G304: the test's own temporary directory.
			rel, _ := filepath.Rel(dir, p)
			files[filepath.ToSlash(rel)] = string(data)
			return rerr
		})
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	for _, d := range []string{"a", "b"} {
		if err := Write(context.Background(), filepath.Join(root, d), sample(), false); err != nil {
			t.Fatal(err)
		}
	}
	a, b := read(filepath.Join(root, "a")), read(filepath.Join(root, "b"))
	if !reflect.DeepEqual(a, b) || len(a) < 15 {
		t.Fatalf("%d and %d files differ", len(a), len(b))
	}
	if _, ok := a["111122223333/eu-west-1/secretsmanager/db%2F!password/describe-secret.json"]; !ok {
		t.Fatalf("escaped secret path missing: %v", keys(a))
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestWriteRefusesAnExistingDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := Write(context.Background(), dir, sample(), false); !errors.Is(err, ErrExists) {
		t.Fatalf("err %v", err)
	}
}

// A failed read of the account's Block Public Access (recorded in the
// manifest, no file) reads back as failed, never as "off".
func TestFailedAccountBlockReadsBackFailed(t *testing.T) {
	root := t.TempDir()
	snap := &awsraw.Snapshot{Accounts: []*awsraw.Account{{ID: "111122223333", Partition: "aws", Calls: []awsraw.Call{
		{Service: "s3control", API: "GetPublicAccessBlock", Target: "111122223333", Status: awsraw.StatusAccessDenied, Error: "AccessDenied"},
	}}}}
	if err := Write(context.Background(), filepath.Join(root, "bundle"), snap, false); err != nil {
		t.Fatal(err)
	}
	out, err := Collect(context.Background(), &collect.Input{Root: root, Path: "bundle", Limits: safeio.DefaultLimits()}, &coverage.Recorder{})
	if err != nil {
		t.Fatal(err)
	}
	if a := out.Accounts[0]; !a.PublicAccessBlockFailed || a.PublicAccessBlock != nil {
		t.Fatalf("account %+v", a)
	}
}

// entries lists root's entries: the bundle and nothing else (no
// <dir>.tmp-* or <dir>.old-* left behind).
func entries(t *testing.T, root string) []string {
	t.Helper()
	es, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// Item 16: the bundle is written atomically. A write cut short (ctx ended
// before the rename) leaves nothing; --force replaces only a bundle.
func TestWriteIsAtomic(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "bundle")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Write(ctx, dir, sample(), false); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: err %v", err)
	}
	if got := entries(t, root); len(got) != 0 {
		t.Fatalf("a cancelled write left %v", got)
	}
	if err := Write(context.Background(), dir, sample(), false); err != nil {
		t.Fatal(err)
	}
	if !IsBundle(dir) || !slices.Equal(entries(t, root), []string{"bundle"}) {
		t.Fatalf("bundle %t, entries %v", IsBundle(dir), entries(t, root))
	}
	if err := Write(context.Background(), dir, sample(), false); !errors.Is(err, ErrExists) {
		t.Fatalf("existing bundle without replace: err %v", err)
	}
	stale := filepath.Join(dir, "stale.json")
	if err := os.WriteFile(stale, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(context.Background(), dir, sample(), true); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) || !slices.Equal(entries(t, root), []string{"bundle"}) {
		t.Fatalf("the old bundle was not replaced (stale: %v), entries %v", err, entries(t, root))
	}
	other := filepath.Join(root, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(context.Background(), other, sample(), true); !errors.Is(err, ErrExists) || IsBundle(other) {
		t.Fatalf("a directory that is not a bundle is never replaced: err %v", err)
	}
}

// A directory without manifest.json is refused, with the reason.
func TestCollectRefusesABundleWithoutManifest(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "snap", "111122223333"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := Collect(context.Background(), &collect.Input{Root: root, Path: "snap"}, &coverage.Recorder{})
	if !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "has no manifest.json") {
		t.Fatalf("err %v", err)
	}
}
