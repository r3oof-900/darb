package rules

import (
	"strings"

	"github.com/r3oof-900/darb/internal/model"
)

// StatementWhere returns statement index of d as JSON, with where it is written:
// its lines when the files say, else the policy's own place in a file, or
// for a policy read from an account the Console page and the read-only
// commands that show it. def: d's DocumentedDefaults key when d is a
// documented default the input does not state (written nowhere).
func StatementWhere(d *model.PolicyDocument, def string, index int) (WhereStatement, bool) {
	if d == nil {
		return WhereStatement{}, false
	}
	stmts := d.Statements()
	for _, st := range stmts {
		if st.Index() != index {
			continue
		}
		ws := WhereStatement{
			Index: index, Of: len(stmts), Sid: st.Sid(), JSON: StatementJSON(st.Input()),
			Policy: d.ID(), PolicyKind: PolicyKindOf(d),
		}
		src := d.Source()
		switch s, written := d.StatementSource(index); {
		case def != "":
			ws.Default = def // not written anywhere
		case written:
			ws.Location = s.Location
		case src.File() != "" && !strings.Contains(d.ID(), ":aws:policy/"):
			ws.Location = *src
		case src.File() == "" && src.ARN() != "":
			ws.Console, ws.Read = Console(d.ID())
		}
		return ws, true
	}
	return WhereStatement{}, false
}

// PolicyKindOf returns the Where* kind of a policy document.
func PolicyKindOf(d *model.PolicyDocument) string {
	switch {
	case strings.HasSuffix(d.ID(), "#trust") || strings.HasSuffix(d.ID(), ".assume_role_policy"):
		return WhereTrust
	case d.Kind() == model.PolicyResource:
		return WhereResource
	}
	return WhereIdentity
}
