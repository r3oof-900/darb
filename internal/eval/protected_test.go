package eval

import "testing"

func TestServiceLinkedRole(t *testing.T) {
	for in, want := range map[string]bool{
		"arn:aws:iam::111122223333:role/aws-service-role/elasticloadbalancing.amazonaws.com/AWSServiceRoleForElasticLoadBalancing": true,
		"arn:aws-cn:iam::111122223333:role/aws-service-role/x.amazonaws.com/AWSServiceRoleForX":                                    true,
		"arn:aws:iam::111122223333:role/app":              false,
		"arn:aws:iam::111122223333:role/service-role/app": false, // a service role, not service-linked
		"arn:aws:s3:::role/aws-service-role/x":            false,
		"*":                                               false,
	} {
		if got := ServiceLinkedRole(in); got != want {
			t.Errorf("ServiceLinkedRole(%q) = %t, want %t", in, got, want)
		}
	}
}
