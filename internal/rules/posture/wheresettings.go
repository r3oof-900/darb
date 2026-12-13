package posture

import (
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

// The "where" of the setting rules: each setting that causes the finding,
// its value now and the value the rule passes with, the setting's own
// lines when a file states it (else the block it goes in, or for an
// account the Console page and a read-only command), and the setting as
// it would be written. A value is the input's, or the documented default
// the finding lists; a line is given only when the files say it.

// live: a resource read from an account (no file).
func live(src *model.SourceLocation) bool { return src.File() == "" && src.ARN() != "" }

// hclSetting: a Terraform setting of block; After is the attribute as it
// would be written (none for a resource read from an account).
func hclSetting(name, value, want string, at, block *model.SourceLocation) rules.WhereSetting {
	s := rules.WhereSetting{Name: name, Value: value, Want: want, Location: *at, Block: *block}
	if !live(block) {
		s.After, s.Lang = name+" = "+want, "hcl"
	}
	return s
}

// tri: a known setting's value as written.
func tri(t model.Tri) string {
	if t == model.True {
		return "true"
	}
	return "false"
}

// imdsWhere: DARB-POST-002, the launch template's http_tokens.
func imdsWhere(ng *model.NodeGroup) *rules.Where {
	at := ng.Settings.At("http_tokens")
	s := hclSetting("http_tokens", `"`+ng.HTTPTokens+`"`, `"required"`, &at, &ng.Source)
	// The setting is the launch template's, not the node group's block.
	s.Block = model.SourceLocation{}
	return &rules.Where{Resource: ng.Cluster + "/" + ng.Name, Settings: []rules.WhereSetting{s}}
}

// keyRotationWhere: DARB-POST-006, enable_key_rotation (stated false, or
// the provider's default when not written).
func keyRotationWhere(r *model.Resource) *rules.Where {
	at := r.SettingAt("enable_key_rotation")
	s := hclSetting("enable_key_rotation", "false", "true", &at, r.Source())
	if slices.Contains(r.Defaulted(), model.DefaultKeyRotationTF) {
		s.Default = model.DefaultKeyRotationTF
	}
	if src := r.Source(); live(src) {
		a := rules.ParseARN(r.ARN())
		s.Console = []string{"KMS", "Customer managed keys", a.Name, "Key rotation"}
		s.Read = [][]string{{"aws", "kms", "get-key-rotation-status", "--key-id", r.ARN(), "--region", a.Region}}
	}
	return &rules.Where{Resource: r.ARN(), Settings: []rules.WhereSetting{s}}
}

// bucketBlockWhere: DARB-POST-005, the bucket's restrict_public_buckets,
// and the account's when it is off too.
func bucketBlockWhere(inv *model.Inventory, j *model.Resource) *rules.Where {
	at := j.SettingAt("restrict_public_buckets")
	s := hclSetting("restrict_public_buckets", tri(j.S3().RestrictPublicBuckets), "true", &at, j.Source())
	if src := j.Source(); !live(src) {
		// The setting is the public access block's, not the bucket's block.
		s.Block = model.SourceLocation{}
	} else {
		name := rules.ParseARN(j.ARN()).Name
		s.Console = []string{"S3", "Buckets", name, "Permissions", "Block public access (bucket settings)"}
		s.Read = [][]string{{"aws", "s3api", "get-public-access-block", "--bucket", name}}
	}
	w := &rules.Where{Resource: j.ARN(), Settings: []rules.WhereSetting{s}}
	for _, a := range inv.AccountBlocks {
		if a.Account == j.Account() && a.RestrictPublicBuckets == model.False {
			w.Settings = append(w.Settings, accountSetting(a, "restrict_public_buckets"))
		}
	}
	return w
}

// accountSetting: one of the account's Block Public Access settings.
func accountSetting(a *model.AccountPublicAccessBlock, name string) rules.WhereSetting {
	at := a.Settings.At(name)
	s := hclSetting(name, "false", "true", &at, &a.Source)
	if live(&a.Source) {
		s.Console = []string{"S3", "Block Public Access settings for this account"}
		s.Read = [][]string{{"aws", "s3control", "get-public-access-block", "--account-id", a.Account}}
	}
	return s
}

// accountBlockWhere: DARB-POST-010, each of the account's four settings
// that is off.
func accountBlockWhere(a *model.AccountPublicAccessBlock) *rules.Where {
	w := &rules.Where{Resource: "account " + a.Account}
	for _, f := range []struct {
		name string
		v    model.Tri
	}{
		{"block_public_acls", a.BlockPublicAcls},
		{"block_public_policy", a.BlockPublicPolicy},
		{"ignore_public_acls", a.IgnorePublicAcls},
		{"restrict_public_buckets", a.RestrictPublicBuckets},
	} {
		if f.v == model.False {
			w.Settings = append(w.Settings, accountSetting(a, f.name))
		}
	}
	return w
}

// podSpecPath: where a workload kind keeps its pod spec, as YAML keys.
func podSpecPath(kind string) []string {
	switch kind {
	case "Pod":
		return []string{"spec"}
	case "CronJob":
		return []string{"spec", "jobTemplate", "spec", "template", "spec"}
	}
	return []string{"spec", "template", "spec"}
}

// yamlUnder: line nested under keys, as YAML (two spaces a level).
func yamlUnder(keys []string, line string) string {
	var b strings.Builder
	for i, k := range keys {
		b.WriteString(strings.Repeat("  ", i) + k + ":\n")
	}
	b.WriteString(strings.Repeat("  ", len(keys)) + line)
	return b.String()
}

// kubectlRead: the read-only kubectl command of an object read from a
// cluster (no file); none for one in the files.
func kubectlRead(src *model.SourceLocation, kind, ns, name string) [][]string {
	if src.File() != "" {
		return nil
	}
	return [][]string{{"kubectl", "get", strings.ToLower(kind), name, "-n", ns, "-o", "yaml"}}
}

// privilegedWhere: DARB-POST-003, each privileged container's
// securityContext.privileged.
func privilegedWhere(w *model.Workload) *rules.Where {
	kind, name := workloadKindName(w)
	out := &rules.Where{Resource: w.Identity()}
	for _, c := range w.PrivilegedContainers() {
		out.Settings = append(out.Settings, rules.WhereSetting{
			Name: "securityContext.privileged", Value: "true", Want: "false", Container: c, Block: *w.Source(),
			After: yamlUnder([]string{"securityContext"}, "privileged: false"), Lang: "yaml",
			Read: kubectlRead(w.Source(), kind, w.Namespace(), name),
		})
	}
	return out
}

// workloadKindName: a workload's kind and name, from its identity
// (".../<namespace>/<Kind>/<name>").
func workloadKindName(w *model.Workload) (kind, name string) {
	f := strings.Split(w.Identity(), "/")
	if len(f) < 2 {
		return "", ""
	}
	return f[len(f)-2], f[len(f)-1]
}

// automountWhere: DARB-POST-004, the pod spec's
// automountServiceAccountToken (stated in the pod spec or its service
// account, or the default), and the RBAC grants that give the account its
// permissions.
func automountWhere(inv *model.Inventory, w *model.Workload, grants []*model.RBACGrant) *rules.Where {
	kind, name := workloadKindName(w)
	s := rules.WhereSetting{
		Name: "automountServiceAccountToken", Value: "true", Want: "false", Block: *w.Source(),
		After: yamlUnder(podSpecPath(kind), "automountServiceAccountToken: false"), Lang: "yaml",
		Read: kubectlRead(w.Source(), kind, w.Namespace(), name),
	}
	switch w.AutomountFrom() {
	case model.AutomountFromServiceAccount:
		for _, sa := range inv.ServiceAccounts {
			if sa.Cluster == w.Cluster() && sa.Namespace == w.Namespace() && sa.Name == w.ServiceAccount() {
				s.Location = sa.Source
			}
		}
	case "":
		s.Default = model.DefaultAutomountToken
	}
	out := &rules.Where{Resource: w.Identity(), Settings: []rules.WhereSetting{s}}
	for _, g := range grants {
		out.RBAC = append(out.RBAC, rules.WhereGrant{RoleKind: g.RoleKind, RoleName: g.RoleName, Location: g.Source})
	}
	return out
}

// defaultDenyWhere: DARB-POST-007, the NetworkPolicy the namespace lacks,
// as a new object.
func defaultDenyWhere(src *model.SourceLocation, ns string) *rules.Where {
	s := rules.WhereSetting{
		Name: "NetworkPolicy", Want: "default-deny-ingress", Lang: "yaml",
		After: "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-ingress\n  namespace: " + ns + "\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress",
		Read:  [][]string{{"kubectl", "get", "networkpolicy", "-n", ns}},
	}
	if src.File() != "" {
		s.Read = nil
	}
	return &rules.Where{Resource: ns, Settings: []rules.WhereSetting{s}}
}

// rootKeyWhere: DARB-POST-009, each active access key of the root user,
// with its dates; seen in the Console signed in as the root user.
func rootKeyWhere(p *model.Principal, c *model.Credentials) *rules.Where {
	w := &rules.Where{Resource: p.Identity()}
	for _, k := range c.Keys {
		if !k.Active {
			continue
		}
		w.Settings = append(w.Settings, rules.WhereSetting{
			Name: "access key", Value: "active", Want: "deleted",
			Created: k.Created, LastUsed: k.LastUsed,
			Console: []string{"IAM", "Security credentials", "Access keys"},
			Read:    [][]string{{"aws", "iam", "get-account-summary", "--query", "SummaryMap.AccountAccessKeysPresent"}},
		})
	}
	return w
}

// broadWhere: DARB-POST-008, each statement that grants a sensitive action
// on every resource or to every principal, with its Resource (or
// Principal) lines marked and where it is written, and the entry points
// that reach the principal.
func broadWhere(name string, h *broadHit, from []string) *rules.Where {
	w := &rules.Where{Resource: name, Reach: from}
	for _, b := range h.stmts {
		ws, ok := rules.StatementWhere(b.doc, "", b.s.Index())
		if !ok {
			continue
		}
		ws.Actions, ws.Scope = b.actions, "resource"
		key := "Resource"
		if _, negated := b.s.Resources(); negated {
			key = "NotResource"
		}
		if b.toEveryone {
			ws.Scope, key = "principal", "Principal"
		}
		ws.Highlight = rules.Highlight(ws.JSON, key)
		if w.Policy == "" {
			w.Policy, w.PolicyKind = b.doc.ID(), ws.PolicyKind
		}
		w.Statements = append(w.Statements, ws)
	}
	return w
}
