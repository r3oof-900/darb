package posture

import (
	"strconv"
	"time"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
	"github.com/r3oof-900/darb/internal/scoring"
)

// OldAccessKey is the rule ID of an active access key older than
// MaxKeyAgeDays (catalog 2.4.0).
const OldAccessKey = "DARB-POST-017"

// MaxKeyAgeDays is the oldest an active key may be: AWS Security Hub control IAM.3 ("IAM users' access keys
// should be rotated every 90 days or less").
const MaxKeyAgeDays = 90

func oldKeyRule() rules.Rule {
	return &rule{
		meta(OldAccessKey, "Active access key older than 90 days",
			"A long-lived access key that is never rotated stays valid wherever it was copied (a laptop, a CI secret, a log): the longer it lives, the likelier it has leaked. The age is counted at the credential report's generation time, never at the scan's.",
			scoring.BaseMedium, []string{"T1078.004", "T1552.001"},
			[]rules.Reference{
				ref("IAM › Rotate access keys", "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html#rotating_access_keys_console"),
				ref("AWS Security Hub › IAM.3", "https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-3"),
			},
			[]string{"29_credential_leak/vulnerable"}, []string{"test:TestOldKeys/young"}),
		graph.High, oldKeys,
	}
}

// oldKeys: an active key whose creation is more than MaxKeyAgeDays before
// the credential report was generated. No report time, or a date that does
// not parse: not reported (the age is unknown; no wall clock is read, so a
// scan stays deterministic).
func oldKeys(in *rules.Input) []hit {
	var out []hit
	for _, p := range in.Inventory.Principals {
		if p.Kind() != model.KindIAMUser && p.Kind() != model.KindAccountRoot {
			continue
		}
		c := in.Inventory.CredentialsOf(p.ID())
		if c == nil || c.Known != model.True {
			continue
		}
		at, err := time.Parse(time.RFC3339, c.Generated)
		if err != nil {
			continue
		}
		var ev []string
		for _, k := range c.Keys {
			created, perr := time.Parse(time.RFC3339, k.Created)
			if !k.Active || perr != nil {
				continue
			}
			if days := int(at.Sub(created).Hours() / 24); days > MaxKeyAgeDays {
				ev = append(ev, "active access key "+k.Label()+": "+strconv.Itoa(days)+" days old at "+c.Generated)
			}
		}
		if len(ev) == 0 {
			continue
		}
		out = append(out, hit{
			resource: p.Identity(), id: p.ID(), location: *p.Source(), evidence: ev,
			where: &rules.Where{Resource: p.Identity(), Settings: []rules.WhereSetting{{
				Name: "access key age", Value: "more than 90 days", Want: "rotated within 90 days, or replaced by a role", Block: c.Source,
			}}},
		})
	}
	return out
}
