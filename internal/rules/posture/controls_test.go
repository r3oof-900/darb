package posture

import (
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

func bucket(name string, enc model.Encryption) *model.Resource {
	return model.NewResource(&model.ResourceInput{
		Kind: model.KindS3Bucket, ARN: "arn:aws:s3:::" + name, Account: "111122223333", Region: "us-east-1",
		Classification: "pii", Encryption: enc,
	})
}

func jewels(rs ...*model.Resource) map[graph.NodeID]*model.Resource {
	out := map[graph.NodeID]*model.Resource{}
	for i, r := range rs {
		out[graph.NodeID(i)] = r
	}
	return out
}

func bucketPolicy(t *testing.T, b *model.Resource, stmts ...*model.StatementInput) *model.AttachedPolicy {
	t.Helper()
	doc, err := model.NewPolicyDocument(&model.PolicyInput{ID: b.ARN() + "#policy", Kind: model.PolicyResource, Version: model.Version2012, Statements: stmts})
	if err != nil {
		t.Fatal(err)
	}
	return &model.AttachedPolicy{Target: b.ID(), Doc: doc}
}

func TestControls(t *testing.T) {
	cmk := bucket("cmk", model.Encryption{Type: "aws:kms", KeyARN: "arn:aws:kms:us-east-1:111122223333:key/k"})
	sse := bucket("sse", model.Encryption{Type: "AES256"})
	managed := bucket("managed", model.Encryption{Type: "aws:kms"})
	unknown := bucket("unknown", model.Encryption{})
	t.Run("customer key", func(t *testing.T) {
		in := &rules.Input{Inventory: &model.Inventory{}, Jewels: jewels(cmk, sse, managed, unknown)}
		fs := run(t, NoCustomerKey, in)
		got := map[string]string{}
		for _, f := range fs {
			got[f.Resource] = f.Factors.Severity
		}
		if len(fs) != 2 || got[sse.ARN()] != "medium" || got[managed.ARN()] != "medium" {
			t.Errorf("SSE-S3 and an AWS managed key only, medium: %v", got)
		}
	})
	t.Run("tls", func(t *testing.T) {
		anyone := model.NewPrincipalSpec(true, nil)
		deny := &model.StatementInput{
			Effect: model.EffectDeny, Principal: anyone, Action: []string{"s3:*"}, Resource: []string{"*"},
			Conditions: []model.Condition{model.NewCondition("Bool", "aws:SecureTransport", []string{"false"})},
		}
		other := &model.StatementInput{
			Effect: model.EffectDeny, Principal: anyone, Action: []string{"s3:PutObject"}, Resource: []string{"*"},
			Conditions: []model.Condition{model.NewCondition("Bool", "aws:SecureTransport", []string{"false"})},
		}
		enforced, open := bucket("enforced", model.Encryption{}), bucket("open", model.Encryption{})
		inv := &model.Inventory{Policies: []*model.AttachedPolicy{bucketPolicy(t, enforced, deny), bucketPolicy(t, open, other)}}
		fs := run(t, NoTLSOnly, &rules.Input{Inventory: inv, Jewels: jewels(enforced, open)})
		if len(fs) != 1 || fs[0].Resource != open.ARN() {
			t.Errorf("only the bucket without a Deny of s3:GetObject over HTTP: %+v", fs)
		}
	})
	t.Run("unused", func(t *testing.T) {
		src := &model.SourceLocation{}
		idle := model.NewPrincipal(model.KindIAMUser, "arn:aws:iam::111122223333:user/idle", "111122223333", src)
		never := model.NewPrincipal(model.KindIAMUser, "arn:aws:iam::111122223333:user/never", "111122223333", src)
		busy := model.NewPrincipal(model.KindIAMUser, "arn:aws:iam::111122223333:user/busy", "111122223333", src)
		at := "2026-11-27T12:00:00Z"
		c := func(p *model.Principal, k model.AccessKey) *model.Credentials {
			return &model.Credentials{Principal: p.ID(), Known: model.True, Generated: at, Keys: []model.AccessKey{k}, KeyCount: 1}
		}
		inv := &model.Inventory{Principals: []*model.Principal{idle, never, busy}, Credentials: []*model.Credentials{
			c(idle, model.AccessKey{Active: true, Created: "2025-01-01T00:00:00Z", LastUsed: "2026-06-01T00:00:00Z"}),
			c(never, model.AccessKey{Active: true, Created: "2026-03-01T00:00:00Z"}),
			c(busy, model.AccessKey{Active: true, Created: "2025-01-01T00:00:00Z", LastUsed: "2026-11-25T00:00:00Z"}),
		}}
		fs := run(t, UnusedAccessKey, &rules.Input{Inventory: inv})
		if len(fs) != 2 || fs[0].Resource == busy.Identity() || fs[1].Resource == busy.Identity() {
			t.Errorf("idle and never-used keys only: %+v", fs)
		}
	})
}

func TestPodSecurity(t *testing.T) {
	w := model.NewWorkload(&model.WorkloadInput{
		Cluster: "prod", Namespace: "ns", Kind: "DaemonSet", Name: "agent", ServiceAccount: "agent",
		Security: model.PodSecurity{
			HostPID: true, HostPaths: []string{"logs=/var/log/agent"}, Capabilities: []string{"agent:NET_BIND_SERVICE"},
			Unrestricted: []string{"agent: runAsNonRoot is not true"}, EnvCredentials: []string{"agent/DB_PASSWORD"},
		},
	})
	in := &rules.Input{Inventory: &model.Inventory{Workloads: []*model.Workload{w}}}
	for id, want := range map[string]string{HostNamespaces: "high", HostPathMount: "high", NotRestricted: "low", EnvCredential: "high", DangerousCaps: ""} {
		fs := run(t, id, in)
		switch {
		case want == "" && len(fs) != 0:
			t.Errorf("%s: NET_BIND_SERVICE is not dangerous: %+v", id, fs)
		case want != "" && (len(fs) != 1 || fs[0].Factors.Severity != want):
			t.Errorf("%s: want one %s finding, got %+v", id, want, fs)
		}
	}
	if got := w.Escapes(); len(got) != 0 {
		t.Errorf("a log hostPath does not leave the container: %v", got)
	}
	esc := model.NewWorkload(&model.WorkloadInput{
		Cluster: "prod", Namespace: "ns", Kind: "Pod", Name: "x",
		Security: model.PodSecurity{HostPaths: []string{"root=/"}, Capabilities: []string{"x:SYS_ADMIN"}},
	})
	if got := esc.Escapes(); len(got) != 2 {
		t.Errorf("hostPath / and SYS_ADMIN leave the container: %v", got)
	}
}
