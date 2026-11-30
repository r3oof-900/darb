package access

import (
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/model"
)

// Item 29: the command of a resolve step depends on what is unknown; the
// live test showed "--plan" for a live AWS policy (darb's object key).
func TestResolveCommandByInputKind(t *testing.T) {
	for _, tc := range []struct {
		u    eval.Unresolved
		want string
	}{
		{eval.Unresolved{Reason: model.UnresolvedPlaceholder("var.bucket")}, "-var-file (bucket)"},
		{eval.Unresolved{Reason: model.UnresolvedPlaceholder("aws_s3_bucket.b.arn")}, "--plan"},
		{eval.Unresolved{Reason: model.UnresolvedPlaceholder("object-key")}, "decide whether those objects hold the data"},
		{eval.Unresolved{Element: "Credentials", Key: "access key count"}, "credential report"},
		{eval.Unresolved{Element: "Condition", Key: "aws:PrincipalOrgID"}, `assume: {"aws:PrincipalOrgID"`},
	} {
		got, ok := resolveCommand(&tc.u)
		if !ok || !strings.Contains(got, tc.want) {
			t.Errorf("%+v: %q %t, want %q", tc.u, got, ok, tc.want)
		}
	}
}
