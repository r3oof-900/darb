package access

import (
	"testing"

	"github.com/r3oof-900/darb/internal/iampolicy"
	"github.com/r3oof-900/darb/internal/model"
)

// Item 12: S3's "public" (S3 User Guide › Blocking public access to your
// Amazon S3 storage › The meaning of "public"), case by case.
func TestPublicPolicy(t *testing.T) {
	allow := func(principal, condition string) string {
		c := ""
		if condition != "" {
			c = `, "Condition": ` + condition
		}
		return `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": ` + principal +
			`, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"` + c + `}]}`
	}
	unresolved := model.UnresolvedPlaceholder("v")
	for _, tc := range []struct {
		name, doc string
		want      model.Tri
	}{
		{"principal star", allow(`"*"`, ""), model.True},
		{"AWS star", allow(`{"AWS": "*"}`, ""), model.True},
		{"one account", allow(`{"AWS": "arn:aws:iam::111122223333:root"}`, ""), model.False},
		{"service principal", allow(`{"Service": "cloudfront.amazonaws.com"}`, ""), model.False},
		{"wildcard in an ARN", allow(`{"AWS": "arn:aws:iam::*:root"}`, ""), model.True},
		{"unresolved principal", allow(`{"AWS": "`+unresolved+`"}`, ""), model.Unknown},
		{"NotPrincipal", `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "s3:GetObject", "Resource": "*"}]}`, model.True},
		{"deny only", `{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*"}]}`, model.False},
		{"fixed SourceIp", allow(`"*"`, `{"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}`), model.False},
		{"one address", allow(`"*"`, `{"IpAddress": {"aws:SourceIp": "203.0.113.7"}}`), model.False},
		{"a /8 is narrow enough", allow(`"*"`, `{"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}`), model.False},
		{"broader than /8", allow(`"*"`, `{"IpAddress": {"aws:SourceIp": "0.0.0.0/1"}}`), model.True},
		{"IPv6 /32", allow(`"*"`, `{"IpAddress": {"aws:SourceIp": "2001:db8::/32"}}`), model.False},
		{"IPv6 broader than /32", allow(`"*"`, `{"IpAddress": {"aws:SourceIp": "2001:db8::/31"}}`), model.True},
		{"not an address", allow(`"*"`, `{"IpAddress": {"aws:SourceIp": "nowhere"}}`), model.True},
		{"negated operator", allow(`"*"`, `{"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}`), model.True},
		{"IfExists", allow(`"*"`, `{"StringEqualsIfExists": {"aws:SourceVpce": "vpce-1a2b3c4d"}}`), model.True},
		{"fixed SourceVpce", allow(`"*"`, `{"StringEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"}}`), model.False},
		{"wildcard SourceVpc", allow(`"*"`, `{"StringLike": {"aws:SourceVpc": "vpc-*"}}`), model.True},
		{"policy variable", allow(`"*"`, `{"StringEquals": {"aws:SourceAccount": "${aws:PrincipalAccount}"}}`), model.True},
		{"unresolved value", allow(`"*"`, `{"StringEquals": {"aws:SourceAccount": "`+unresolved+`"}}`), model.Unknown},
		{"PrincipalOrgID", allow(`"*"`, `{"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}`), model.False},
		{"set operator", allow(`"*"`, `{"ForAnyValue:StringEquals": {"aws:SourceArn": ["arn:aws:cloudfront::111122223333:distribution/E1"]}}`), model.False},
		{"another key", allow(`"*"`, `{"StringEquals": {"s3:prefix": "public/"}}`), model.True},
		{"access point name wildcard", allow(`"*"`, `{"StringLike": {"s3:DataAccessPointArn": "arn:aws:s3:us-east-1:111122223333:accesspoint/*"}}`), model.False},
		{"access point account wildcard", allow(`"*"`, `{"StringLike": {"s3:DataAccessPointArn": "arn:aws:s3:us-east-1:*:accesspoint/*"}}`), model.True},
		{"not an access point ARN", allow(`"*"`, `{"StringEquals": {"s3:DataAccessPointArn": "arn:aws:s3:::b"}}`), model.True},
		{"fixed userid", allow(`"*"`, `{"StringEquals": {"aws:userid": "AIDAEXAMPLE"}}`), model.False},
		{"role session wildcard", allow(`"*"`, `{"StringLike": {"aws:userid": "AROAEXAMPLE:*"}}`), model.True},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := iampolicy.Parse([]byte(tc.doc), &iampolicy.Options{ID: "p", Kind: model.PolicyResource, Placeholders: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := PublicPolicy(d); got != tc.want {
				t.Fatalf("public %v, want %v", got, tc.want)
			}
		})
	}
	if PublicPolicy(nil) != model.False {
		t.Error("no policy is not public")
	}
}
