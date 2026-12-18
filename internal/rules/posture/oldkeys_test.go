package posture

import (
	"testing"

	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

func TestOldKeys(t *testing.T) {
	src := &model.SourceLocation{}
	u := func(n string) *model.Principal {
		return model.NewPrincipal(model.KindIAMUser, "arn:aws:iam::111122223333:user/"+n, "111122223333", src)
	}
	old, young, inactive, noReport, badDate := u("old"), u("young"), u("inactive"), u("noreport"), u("baddate")
	at := "2026-11-27T12:00:00Z"
	c := func(p *model.Principal, gen string, keys ...model.AccessKey) *model.Credentials {
		return &model.Credentials{Principal: p.ID(), Known: model.True, Generated: gen, Keys: keys, KeyCount: len(keys)}
	}
	inv := &model.Inventory{
		Principals: []*model.Principal{old, young, inactive, noReport, badDate},
		Credentials: []*model.Credentials{
			c(old, at, model.AccessKey{Active: true, Created: "2026-02-01T00:00:00+00:00"}),
			c(young, at, model.AccessKey{Active: true, Created: "2026-10-01T00:00:00+00:00"}),
			c(inactive, at, model.AccessKey{Active: false, Created: "2025-01-01T00:00:00+00:00"}),
			c(noReport, "", model.AccessKey{Active: true, Created: "2025-01-01T00:00:00+00:00"}),
			c(badDate, at, model.AccessKey{Active: true, Created: "N/A"}),
		},
	}
	fs := run(t, OldAccessKey, &rules.Input{Inventory: inv})
	if len(fs) != 1 || fs[0].Resource != old.Identity() || fs[0].Factors.Severity != "medium" {
		t.Errorf("only the active key older than 90 days at the report: %+v", fs)
	}
	t.Run("young", func(t *testing.T) {
		in := &rules.Input{Inventory: &model.Inventory{Principals: []*model.Principal{young}, Credentials: inv.Credentials[1:2]}}
		if fs := run(t, OldAccessKey, in); len(fs) != 0 {
			t.Errorf("%+v", fs)
		}
	})
}
