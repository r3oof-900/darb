package app

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPerformanceAdminsRoles (item 25): ci (a direct read and
// iam:CreateAccessKey on "*"), 10 administrators (Allow "*" on "*") and
// 500 roles that trust the account and read the bucket. Before the pruning
// of dominated escalations (access/dominated.go) this took 57 s and built
// 796 205 edges: each role's "any permission" node reached every other
// role. The edge count is exact and the bound on it catches the explosion
// on any machine; the time bound has room for slow runners. It runs only
// with DARB_PERF=1 (CI runs it in a step of its own, without -race).
func TestPerformanceAdminsRoles(t *testing.T) {
	t.Parallel()
	if os.Getenv("DARB_PERF") == "" {
		t.Skip("set DARB_PERF=1 (CI's performance step)")
	}
	dir := t.TempDir()
	writeAdminsRolesSnapshot(t, dir, 10, 500)
	in := scansFor(t, dir)["normalized.golden.json"]
	l, err := Load(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	a, err := Analyze(l, in.Config, DefaultFailOn)
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("10 admins x 500 roles: %v, %d nodes, %d edges, %d findings", took.Round(time.Millisecond), a.Graph.Nodes, a.Graph.Edges, len(a.Findings))
	if a.Graph.Edges > 50000 {
		t.Errorf("%d edges, want at most 50 000 (32 505 when measured; 796 205 before the pruning)", a.Graph.Edges)
	}
	if took > 4*time.Second {
		t.Errorf("the analysis took %v, want at most 4 s (1.4 s when measured; 57 s before)", took)
	}
}

// writeAdminsRolesSnapshot writes a darb-snapshot/v1 bundle (synthetic).
func writeAdminsRolesSnapshot(t *testing.T, dir string, admins, roles int) {
	t.Helper()
	const acct = "111122223333"
	const bucket = "acme-customer-pii"
	doc := func(stmts ...map[string]any) map[string]any {
		return map[string]any{"Version": "2012-10-17", "Statement": stmts}
	}
	allow := func(action, resource string) map[string]any {
		return map[string]any{"Effect": "Allow", "Action": action, "Resource": resource}
	}
	read := allow("s3:GetObject", "arn:aws:s3:::"+bucket+"/*")
	user := func(name string, policy map[string]any) map[string]any {
		return map[string]any{
			"Path": "/", "UserName": name, "UserId": "AIDA" + strings.ToUpper(name), "Arn": "arn:aws:iam::" + acct + ":user/" + name,
			"UserPolicyList": []any{map[string]any{"PolicyName": "inline", "PolicyDocument": policy}},
			"GroupList":      []any{}, "AttachedManagedPolicies": []any{}, "Tags": []any{},
		}
	}
	users := []any{user("ci", doc(read, allow("iam:CreateAccessKey", "*")))}
	for i := range admins {
		users = append(users, user(fmt.Sprintf("admin%d", i), doc(allow("*", "*"))))
	}
	trust := doc(map[string]any{"Effect": "Allow", "Principal": map[string]any{"AWS": "arn:aws:iam::" + acct + ":root"}, "Action": "sts:AssumeRole"})
	var rs []any
	for i := range roles {
		name := fmt.Sprintf("role%04d", i)
		rs = append(rs, map[string]any{
			"Path": "/", "RoleName": name, "RoleId": "AROA" + strings.ToUpper(name), "Arn": "arn:aws:iam::" + acct + ":role/" + name,
			"AssumeRolePolicyDocument": trust, "RolePolicyList": []any{map[string]any{"PolicyName": "read", "PolicyDocument": doc(read)}},
			"AttachedManagedPolicies": []any{}, "Tags": []any{},
		})
	}
	write := func(rel string, v any) {
		p := filepath.Join(dir, "snapshot", filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := acct + "/"
	write(a+"iam/get-account-authorization-details.json", map[string]any{"UserDetailList": users, "GroupDetailList": []any{}, "RoleDetailList": rs, "Policies": []any{}})
	report := "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active," +
		"access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service," +
		"access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service," +
		"cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated\n"
	row := func(name, arn string, key bool) string {
		k := "false,N/A,N/A,N/A,N/A"
		if key {
			k = "true,2026-03-01T09:00:00+00:00,2026-11-25T10:00:00+00:00,us-east-1,s3"
		}
		pw := "false"
		if name == "<root_account>" {
			pw = "not_supported"
		}
		return strings.Join([]string{name, arn, "2026-01-05T10:00:00+00:00", pw, "N/A", "N/A", "N/A", "false", k, "false,N/A,N/A,N/A,N/A", "false,N/A,false,N/A"}, ",") + "\n"
	}
	report += row("<root_account>", "arn:aws:iam::"+acct+":root", false)
	calls := []map[string]any{}
	call := func(service, region, api, target string) {
		calls = append(calls, map[string]any{"account": acct, "service": service, "region": region, "api": api, "target": target, "status": "ok"})
	}
	call("iam", "", "GetAccountAuthorizationDetails", "")
	call("iam", "", "GenerateCredentialReport", "")
	call("iam", "", "GetCredentialReport", "")
	names := []string{"ci"}
	for i := range admins {
		names = append(names, fmt.Sprintf("admin%d", i))
	}
	for _, name := range names {
		report += row(name, "arn:aws:iam::"+acct+":user/"+name, name == "ci")
		keys := []any{}
		if name == "ci" {
			keys = append(keys, map[string]any{"UserName": "ci", "AccessKeyId": "AKIAEXAMPLECIUSER001", "Status": "Active", "CreateDate": "2026-03-01T09:00:00+00:00"})
		}
		write(a+"iam/users/"+name+"/list-access-keys.json", map[string]any{"AccessKeyMetadata": keys})
		call("iam", "", "ListAccessKeys", name)
	}
	write(a+"iam/get-credential-report.json", map[string]any{
		"Content": base64.StdEncoding.EncodeToString([]byte(report)), "ReportFormat": "text/csv", "GeneratedTime": "2026-11-27T12:00:00+00:00",
	})
	b := a + "s3/" + bucket + "/"
	write(b+"get-bucket-encryption.json", map[string]any{"ServerSideEncryptionConfiguration": map[string]any{"Rules": []any{
		map[string]any{"ApplyServerSideEncryptionByDefault": map[string]any{"SSEAlgorithm": "AES256"}},
	}}})
	write(b+"get-bucket-location.json", map[string]any{"LocationConstraint": nil})
	write(b+"get-bucket-tagging.json", map[string]any{"TagSet": []any{map[string]any{"Key": "DataClass", "Value": "pii"}}})
	write(b+"get-public-access-block.json", map[string]any{"PublicAccessBlockConfiguration": map[string]any{
		"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true,
	}})
	write(b+"get-bucket-ownership-controls.json", map[string]any{"OwnershipControls": map[string]any{"Rules": []any{map[string]any{"ObjectOwnership": "BucketOwnerEnforced"}}}})
	call("s3", "", "ListBuckets", "")
	call("s3", "", "GetBucketLocation", bucket)
	for _, api := range []string{"GetBucketEncryption", "GetBucketTagging", "GetPublicAccessBlock", "GetBucketOwnershipControls", "GetBucketPolicy"} {
		call("s3", "us-east-1", api, bucket)
	}
	write("manifest.json", map[string]any{"format": "darb-snapshot/v1", "accounts": []any{map[string]any{"id": acct, "partition": "aws"}}, "calls": calls})
}
