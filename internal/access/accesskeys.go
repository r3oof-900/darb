package access

import (
	"strings"

	"github.com/r3oof-900/darb/internal/eval"
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/scoring"
)

// accessKeys adds, for every IAM user and the root with an active access
// key (or whose keys are not in the input), its access-keys node and
// HOLDS_KEY to the principal: the entry of a credential-leak path (item 21).
// The edge's one side deactivates the keys, a manual step: darb shows the
// CLI and never runs it. Cost 9 for a user, 1 for the root (SCORING.md
// §4.1); a key cut loses every tie (cutnet.go).
func (b *builder) accessKeys() {
	byID := map[model.ID]*model.Principal{}
	for _, p := range b.users {
		byID[p.ID()] = p
	}
	for _, c := range b.inv.Credentials {
		p, ok := byID[c.Principal]
		state := c.ActiveKey()
		if !ok || state == model.False {
			continue
		}
		keys := model.AccessKeysID(p.ID())
		b.g.Node(keys, model.KindAccessKeys, model.AccessKeysIdentity(p.Identity()))
		sub := "user"
		if p.Kind() == model.KindAccountRoot {
			sub = scoring.SubRoot
		}
		b.edge(keys, p.ID(), graph.HoldsKey, sub, &eval.Decision{Verdict: eval.Allow}, func(e *graph.Edge) {
			e.Evidence = c.Evidence()
			e.Fixes = []graph.Fix{{
				Side: graph.SideCredential, Kind: graph.FixRevoke, Policy: keyStep(p, c, state),
				Cost: scoring.FixCost(graph.HoldsKey, sub, graph.SideCredential, graph.FixRevoke),
			}}
		})
	}
}

// keyStep: what to run by hand. Every active key is in one step (one
// change: the leaked key is any of them), each named by its masked ID;
// when the keys are not in the input the step starts by listing them.
func keyStep(p *model.Principal, c *model.Credentials, state model.Tri) string {
	user := ""
	who := "the account root user"
	if p.Kind() != model.KindAccountRoot {
		user = " --user-name " + p.Identity()[strings.LastIndex(p.Identity(), "/")+1:]
		who = "IAM user " + p.Identity()
	}
	var ids []string
	for _, k := range c.Keys {
		if k.Active {
			id := "<the key>"
			if k.ID != "" {
				id = "<the key ending " + k.ID[max(0, len(k.ID)-4):] + ">"
			}
			ids = append(ids, id)
		}
	}
	var b strings.Builder
	b.WriteString(who + ": deactivate every active access key, then delete it once nothing uses it (manual; darb does not run it). ")
	if state != model.True || len(ids) == 0 {
		b.WriteString("Its keys are not in the input: list them first, aws iam list-access-keys" + user + "; then, for each active one, ")
		ids = []string{"<id>"}
	}
	for i, id := range ids {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString("aws iam update-access-key" + user + " --access-key-id " + id + " --status Inactive")
	}
	if p.Kind() == model.KindAccountRoot {
		b.WriteString(" (signed in as the root user; the root should have no access key)")
	}
	return b.String()
}
