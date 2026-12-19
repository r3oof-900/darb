package posture

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// Rule IDs of catalog 2.5.0, key management and authenticators (NIST SP
// 800-53 SC-12, SC-13, IA-5).
const (
	NoCustomerKey   = "DARB-POST-018"
	NoTLSOnly       = "DARB-POST-019"
	LegacySAToken   = "DARB-POST-020" //nolint:gosec // G101: a rule ID, not a credential.
	EnvCredential   = "DARB-POST-021" //nolint:gosec // G101: a rule ID, not a credential.
	UnusedAccessKey = "DARB-POST-022"
)

// MaxUnusedDays is the longest an active key may stay unused: AWS Security
// Hub control IAM.22 ("IAM user credentials unused for 45 days should be
// removed") uses 45; CIS AWS Foundations 1.12 uses 45 too. darb reports at
// 90, the rotation bound of DARB-POST-017, so a key is reported once it is
// both old enough to rotate and idle for as long.
const MaxUnusedDays = 90

func controlRules() []rules.Rule {
	return []rules.Rule{
		&rule{
			meta(NoCustomerKey, "Crown-jewel data is not encrypted with a customer managed KMS key",
				"The data is encrypted with SSE-S3 (AES256) or an AWS managed key (aws/s3, aws/secretsmanager, aws/ssm), or not encrypted at all: no key policy of yours decides who may decrypt it, the key cannot be disabled or scheduled for deletion to cut every reader at once, and its use cannot be limited by encryption context. High when the data is not encrypted (an SSM String parameter), medium otherwise.",
				scoring.BaseMedium, []string{"T1530"},
				[]rules.Reference{
					ref("KMS › AWS KMS keys › Customer keys and AWS keys", "https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html#key-mgmt"),
					ref("S3 › Using server-side encryption with AWS KMS keys (SSE-KMS)", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html"),
				},
				[]string{"12_public_bucket/vulnerable"}, []string{"01_classic/vulnerable"}),
			graph.High, noCustomerKey,
		},
		&rule{
			meta(NoTLSOnly, "Crown-jewel bucket accepts requests without TLS",
				"The bucket policy has no Deny of requests where aws:SecureTransport is false: S3 then serves the data over plain HTTP to any caller that asks for it, readable and alterable on the way. A Deny of every S3 action (or of s3:GetObject) with Bool or BoolIfExists aws:SecureTransport false passes.",
				scoring.BaseMedium, []string{"T1557"},
				[]rules.Reference{
					ref("S3 › Enforcing encryption in transit (aws:SecureTransport)", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html"),
					ref("AWS Security Hub › S3.5", "https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-5"),
				},
				[]string{"01_classic/vulnerable"}, []string{"test:TestControls/tls"}),
			graph.High, noTLSOnly,
		},
		&rule{
			meta(LegacySAToken, "Long-lived service account token Secret",
				"A Secret of type kubernetes.io/service-account-token holds a token that never expires and is not bound to a pod: whoever reads the Secret, now or from a backup, authenticates as the service account until the Secret is deleted. Kubernetes issues short-lived projected tokens instead (TokenRequest). High when the account has RBAC permissions, medium otherwise.",
				scoring.BaseMedium, []string{"T1528", "T1552.007"},
				[]rules.Reference{
					ref("Kubernetes › Service account token Secrets", "https://kubernetes.io/docs/concepts/security/service-accounts/#get-a-token"),
					ref("Kubernetes › Manually create a long-lived API token", "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#manually-create-an-api-token-for-a-serviceaccount"),
				},
				[]string{"30_sa_token_secret/vulnerable"}, []string{"01_classic/vulnerable"}),
			graph.High, legacyTokens,
		},
		&rule{
			meta(EnvCredential, "Credential written in a pod spec",
				"An environment variable holds a credential written in the manifest itself (an AWS access key ID, or a variable named like a password, secret, token or key): anyone who can read the workload, its Git history or its rendered chart has it, and rotating it means a new deployment. Reference a Secret (valueFrom.secretKeyRef) or use a role instead. The value is never shown.",
				scoring.BaseHigh, []string{"T1552.001"},
				[]rules.Reference{
					ref("Kubernetes › Secrets › Using Secrets as environment variables", "https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-environment-variables"),
					ref("Kubernetes › Good practices for Kubernetes Secrets", "https://kubernetes.io/docs/concepts/security/secrets-good-practices/"),
				},
				[]string{"41_pod_security/vulnerable"}, []string{"41_pod_security/fixed"}),
			graph.High, envCredentials,
		},
		&rule{
			meta(UnusedAccessKey, "Active access key unused for more than 90 days",
				"An active access key that has not been used for more than 90 days at the credential report's generation time, or never, is a standing credential nobody needs: it can only be used by whoever copied it. Deactivate and delete it. Not reported without a report time.",
				scoring.BaseMedium, []string{"T1078.004"},
				[]rules.Reference{
					ref("IAM › Finding unused AWS credentials", "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_finding-unused.html"),
					ref("AWS Security Hub › IAM.22", "https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-22"),
				},
				[]string{"test:TestControls/unused"}, []string{"29_credential_leak/vulnerable"}),
			graph.High, unusedKeys,
		},
	}
}

// classified: a jewel posture rules report on (an unclassified bucket is a
// jewel for paths only, SCORING.md §1.2).
func classified(j *model.Resource) bool {
	class, _ := j.Classification()
	return class != model.ClassUnclassified
}

func noCustomerKey(in *rules.Input) []hit {
	var out []hit
	for _, j := range in.Jewels {
		if !classified(j) || j.Kind() == model.KindK8sSecret {
			continue
		}
		enc := j.Encryption()
		var ev, want string
		base := 0
		switch {
		case enc.Type == "none":
			ev, base = "not encrypted", scoring.BaseHigh
		case enc.Type == "AES256":
			ev = "SSE-S3 (AES256)"
		case strings.HasPrefix(enc.Type, "aws:kms") && enc.KeyARN == "":
			ev = "an AWS managed key"
		default:
			continue // a customer managed key, or encryption not in the input
		}
		want = "a customer managed KMS key"
		h := hit{
			base: base, resource: j.ARN(), id: j.ID(), location: *j.Source(), evidence: []string{"encrypted with " + ev + " at " + j.Source().String()},
			where: &rules.Where{Resource: j.ARN(), Settings: []rules.WhereSetting{{Name: "encryption", Value: ev, Want: want, Block: *j.Source()}}},
		}
		for _, d := range j.Defaulted() {
			if d == model.DefaultS3Encryption {
				h.defaults = []string{d}
				h.where.Settings[0].Default = d
			}
		}
		out = append(out, h)
	}
	return out
}

func noTLSOnly(in *rules.Input) []hit {
	var out []hit
	for _, j := range in.Jewels {
		if !classified(j) || j.Kind() != model.KindS3Bucket {
			continue
		}
		enforced, known := tlsDenied(in.Inventory, j.ID())
		if enforced || !known {
			continue
		}
		out = append(out, hit{
			resource: j.ARN(), id: j.ID(), location: *j.Source(),
			evidence: []string{"no bucket policy statement denies aws:SecureTransport false"},
			where: &rules.Where{Resource: j.ARN(), Settings: []rules.WhereSetting{{
				Name: "bucket policy", Value: "no Deny on aws:SecureTransport false", Want: `Deny s3:* when "Bool": {"aws:SecureTransport": "false"}`, Block: *j.Source(),
			}}},
		})
	}
	return out
}

// tlsDenied: whether the bucket's policies deny a request without TLS; known
// is false when a Deny that could decide it is not resolved (an unknown
// policy, a placeholder).
func tlsDenied(inv *model.Inventory, bucket model.ID) (denied, known bool) {
	known = true
	for _, p := range inv.Policies {
		if p.Target != bucket || p.Doc == nil || p.Doc.Kind() != model.PolicyResource {
			continue
		}
		for _, s := range p.Doc.Statements() {
			switch deniesHTTP(s) {
			case model.True:
				return true, true
			case model.Unknown:
				known = false
			case model.False:
			}
		}
	}
	return false, known
}

// deniesHTTP: a Deny of s3:GetObject (or a wildcard over it) when
// aws:SecureTransport is false (Bool or BoolIfExists); Unknown when its
// actions are not resolved.
func deniesHTTP(s *model.Statement) model.Tri {
	if s.Effect() != model.EffectDeny {
		return model.False
	}
	acts, notAct := s.Actions()
	if model.ContainsUnresolved(strings.Join(acts, " ")) {
		return model.Unknown
	}
	if notAct || !coversGetObject(acts) {
		return model.False
	}
	for _, c := range s.Conditions() {
		op := strings.ToLower(c.Operator())
		if (op == "bool" || op == "boolifexists") && strings.EqualFold(c.Key(), "aws:SecureTransport") &&
			slices.ContainsFunc(c.Values(), func(v string) bool { return strings.EqualFold(v, "false") }) {
			return model.True
		}
	}
	return model.False
}

func coversGetObject(acts []string) bool {
	for _, a := range acts {
		switch strings.ToLower(a) {
		case "*", "s3:*", "s3:get*", "s3:getobject", "s3:getobject*":
			return true
		}
	}
	return false
}

func legacyTokens(in *rules.Input) []hit {
	var out []hit
	for _, r := range in.Inventory.Resources {
		tok, ok := r.Token()
		if !ok || !tok.ByType {
			continue
		}
		cluster, ns, ok := secretScope(r.ARN())
		if !ok {
			continue
		}
		var roles []string
		for _, g := range in.Inventory.RBAC {
			if len(g.Rules) > 0 && model.GrantCovers(g, cluster, ns, tok.Account) {
				roles = append(roles, g.RoleKind+"/"+g.RoleName)
			}
		}
		h := hit{
			resource: r.ARN(), id: r.ID(), location: *r.Source(),
			evidence: []string{"type kubernetes.io/service-account-token for service account " + ns + "/" + tok.Account},
			where: &rules.Where{Resource: r.ARN(), Settings: []rules.WhereSetting{{
				Name: "type", Value: model.SecretTypeServiceAccountToken, Want: "no Secret; a projected token (TokenRequest)", Block: *r.Source(),
			}}},
		}
		if len(roles) > 0 {
			h.base = scoring.BaseHigh
			h.evidence = append(h.evidence, "the account is bound to "+strings.Join(roles, ", "))
		}
		out = append(out, h)
	}
	return out
}

// secretScope: the cluster and namespace of a Secret's identity
// ("k8s:<cluster>/<namespace>/Secret/<name>").
func secretScope(identity string) (cluster, ns string, ok bool) {
	rest, found := strings.CutPrefix(identity, "k8s:")
	i := strings.LastIndex(rest, "/Secret/")
	if !found || i < 0 {
		return "", "", false
	}
	j := strings.LastIndex(rest[:i], "/")
	if j < 0 {
		return "", "", false
	}
	return rest[:j], rest[j+1 : i], true
}

func envCredentials(in *rules.Input) []hit {
	var out []hit
	for _, w := range in.Inventory.Workloads {
		creds := w.Security().EnvCredentials
		if len(creds) == 0 {
			continue
		}
		kind, name := workloadKindName(w)
		h := hit{resource: w.Identity(), id: w.ID(), location: *w.Source(), where: &rules.Where{Resource: w.Identity()}}
		for _, c := range creds {
			container, env, _ := strings.Cut(c, "/")
			h.evidence = append(h.evidence, "env "+env+" of container "+container+" has a value written in the spec")
			h.where.Settings = append(h.where.Settings, rules.WhereSetting{
				Name: "env " + env, Value: "a value written in the spec", Want: "valueFrom.secretKeyRef", Container: container, Block: *w.Source(),
				Read: kubectlRead(w.Source(), kind, w.Namespace(), name),
			})
		}
		out = append(out, h)
	}
	return out
}

func unusedKeys(in *rules.Input) []hit {
	var out []hit
	for _, p := range in.Inventory.Principals {
		if p.Kind() != model.KindIAMUser && p.Kind() != model.KindAccountRoot {
			continue
		}
		c := in.Inventory.CredentialsOf(p.ID())
		ev := idleKeys(c)
		if len(ev) == 0 {
			continue
		}
		out = append(out, hit{
			resource: p.Identity(), id: p.ID(), location: *p.Source(), evidence: ev,
			where: &rules.Where{Resource: p.Identity(), Settings: []rules.WhereSetting{{
				Name: "access key last used", Value: "more than 90 days ago, or never", Want: "deactivated and deleted", Block: c.Source,
			}}},
		})
	}
	return out
}

// idleKeys: one line per active key idle for more than MaxUnusedDays at the
// credential report's time; none without a known report time.
func idleKeys(c *model.Credentials) []string {
	if c == nil || c.Known != model.True {
		return nil
	}
	at, err := time.Parse(time.RFC3339, c.Generated)
	if err != nil {
		return nil
	}
	var ev []string
	for _, k := range c.Keys {
		days, ok := idleDays(at, k)
		if !k.Active || !ok || days <= MaxUnusedDays {
			continue
		}
		use := "never used"
		if k.LastUsed != "" {
			use = "unused for " + strconv.Itoa(days) + " days"
		}
		ev = append(ev, "active access key "+k.Label()+": "+use+" at "+c.Generated)
	}
	return ev
}

// idleDays: days since the key's last use, or since its creation when the
// report says it was never used (N/A); ok is false when a date does not
// parse.
func idleDays(at time.Time, k model.AccessKey) (int, bool) {
	since := k.LastUsed
	if since == "" {
		since = k.Created
	}
	t, err := time.Parse(time.RFC3339, since)
	if err != nil {
		return 0, false
	}
	return int(at.Sub(t).Hours() / 24), true
}
