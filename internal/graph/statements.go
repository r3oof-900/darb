package graph

import "strconv"

// Statement describes one policy statement a fix changes (item 44): its
// name and its actions, so a step can say what it removes and what stays.
type Statement struct {
	Sid     string
	Actions []string
	// NotAction: Actions lists the actions the statement does not grant.
	NotAction bool
}

type statements map[string]Statement

func statementKey(policy string, index int) string { return policy + "#" + strconv.Itoa(index) }

// SetStatement records statement index of policy.
func (b *Builder) SetStatement(policy string, index int, s *Statement) {
	if b.stmts == nil {
		b.stmts = statements{}
	}
	b.stmts[statementKey(policy, index)] = *s
}

// Statement returns statement index of policy, recorded by the builder.
func (g *Graph) Statement(policy string, index int) (Statement, bool) {
	s, ok := g.stmts[statementKey(policy, index)]
	return s, ok
}

// Name returns the statement's Sid, or its position when it has none.
func (s *Statement) Name(index int) string {
	if s.Sid != "" {
		return s.Sid
	}
	return "statement " + strconv.Itoa(index)
}

// EachEdge calls f on every edge added so far (before Build).
func (b *Builder) EachEdge(f func(*Edge)) {
	for i := range b.edges {
		f(&b.edges[i])
	}
}
