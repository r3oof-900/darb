package posture

import (
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// ConsoleWithoutMFA is the rule ID of a console password without MFA
// (catalog 2.4.0).
const ConsoleWithoutMFA = "DARB-POST-016"

func consoleMFARule() rules.Rule {
	return &rule{
		meta(ConsoleWithoutMFA, "Console password without MFA",
			"An IAM user, or the root user, signs in to the console with a password alone: a phished or reused password is the account. The credential report shows password_enabled true and mfa_active false; the root user without MFA is critical.",
			scoring.BaseHigh, []string{"T1078.004", "T1110"},
			[]rules.Reference{ref("IAM › Using multi-factor authentication (MFA) in AWS", "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html")},
			[]string{"test:TestConsoleMFA/user"}, []string{"29_credential_leak/vulnerable"}),
		graph.High, consoleWithoutMFA,
	}
}

// consoleWithoutMFA: the credential report (or the snapshot) states a
// password and no MFA device. An unknown password or MFA is not reported
// (the report is the only source; a missing report is a coverage gap of its
// own).
func consoleWithoutMFA(in *rules.Input) []hit {
	var out []hit
	for _, p := range in.Inventory.Principals {
		if p.Kind() != model.KindIAMUser && p.Kind() != model.KindAccountRoot {
			continue
		}
		c := in.Inventory.CredentialsOf(p.ID())
		if c == nil || c.Known != model.True || c.Password != model.True || c.MFA != model.False {
			continue
		}
		ev := []string{"password_enabled: true, mfa_active: false"}
		if c.Generated != "" {
			ev = append(ev, "credential report generated "+c.Generated)
		}
		h := hit{
			resource: p.Identity(), id: p.ID(), location: *p.Source(), evidence: ev,
			where: &rules.Where{Resource: p.Identity(), Settings: []rules.WhereSetting{{Name: "mfa_active", Value: "false", Want: "true", Block: c.Source}}},
		}
		if p.Kind() == model.KindAccountRoot {
			h.base = scoring.BaseCritical
		}
		out = append(out, h)
	}
	return out
}
