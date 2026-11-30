package access

import (
	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
)

// statements records in the graph every statement a fix changes, with its
// name and actions (item 44): a step then says what it removes and what
// stays.
func (b *builder) statements() {
	docs := b.docsByID()
	var record func(fx *graph.Fix)
	record = func(fx *graph.Fix) {
		for _, gr := range fx.Grants {
			if st, ok := statementOf(docs[gr.Policy], gr.Statement); ok {
				actions, not := st.Actions()
				b.g.SetStatement(gr.Policy, gr.Statement, &graph.Statement{Sid: st.Sid(), Actions: actions, NotAction: not})
			}
		}
		for i := range fx.With {
			record(&fx.With[i])
		}
	}
	b.g.EachEdge(func(e *graph.Edge) {
		for i := range e.Fixes {
			record(&e.Fixes[i])
		}
	})
}

// docsByID: every identity, resource, boundary and trust policy by ID.
func (b *builder) docsByID() map[string]*model.PolicyDocument {
	docs := map[string]*model.PolicyDocument{}
	add := func(d *model.PolicyDocument) {
		if d != nil {
			docs[d.ID()] = d
		}
	}
	for _, ds := range b.policies {
		for _, d := range ds {
			add(d)
		}
	}
	for _, d := range b.boundaries {
		add(d)
	}
	for _, d := range b.trusts {
		add(d)
	}
	return docs
}

// statementOf: the statement of d at index (nil d: none).
func statementOf(d *model.PolicyDocument, index int) (*model.Statement, bool) {
	if d == nil {
		return nil, false
	}
	for _, st := range d.Statements() {
		if st.Index() == index {
			return st, true
		}
	}
	return nil, false
}
