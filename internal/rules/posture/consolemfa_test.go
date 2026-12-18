package posture

import (
	"testing"

	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

func TestConsoleMFA(t *testing.T) {
	src := &model.SourceLocation{}
	user := func(name string) *model.Principal {
		return model.NewPrincipal(model.KindIAMUser, "arn:aws:iam::111122223333:user/"+name, "111122223333", src)
	}
	root := model.NewPrincipal(model.KindAccountRoot, "arn:aws:iam::111122223333:root", "111122223333", src)
	alice, bob, carol, dave := user("alice"), user("bob"), user("carol"), user("dave")
	creds := func(p *model.Principal, known, pw, mfa model.Tri) *model.Credentials {
		return &model.Credentials{Principal: p.ID(), Known: known, Password: pw, MFA: mfa, KeyCount: -1}
	}
	inv := &model.Inventory{
		Principals: []*model.Principal{alice, bob, carol, dave, root},
		Credentials: []*model.Credentials{
			creds(alice, model.True, model.True, model.False),   // reported
			creds(bob, model.True, model.True, model.True),      // MFA on
			creds(carol, model.True, model.False, model.False),  // no password
			creds(dave, model.Unknown, model.True, model.False), // no report: not decided here
			creds(root, model.True, model.True, model.False),    // root: critical
		},
	}
	t.Run("user", func(t *testing.T) {
		fs := run(t, ConsoleWithoutMFA, &rules.Input{Inventory: inv})
		if len(fs) != 2 || fs[0].Resource != alice.Identity() || fs[0].Factors.Severity != "high" ||
			fs[1].Resource != root.Identity() || fs[1].Factors.Severity != "critical" {
			t.Errorf("%+v", fs)
		}
	})
}
