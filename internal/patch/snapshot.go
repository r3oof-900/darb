package patch

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/remediate"
)

// Policies read from an offline snapshot or a live account are fixed as a
// complete JSON policy document, ready for iam:PutRolePolicy (or, when no
// statement remains, iam:DeleteRolePolicy) — never as a Terraform diff. For
// the level-2 verification the same document is written into a copy of the
// snapshot, so the rescan reads it.

// docJSON renders a policy document as IAM JSON.
func docJSON(d *model.PolicyDocument) (string, error) {
	stmts := make([]map[string]any, 0, len(d.Statements()))
	for _, s := range d.Statements() {
		stmts = append(stmts, statementMap(s))
	}
	version := d.Version()
	if version == "" {
		version = model.Version2012
	}
	b, err := json.MarshalIndent(map[string]any{"Version": version, "Statement": stmts}, "", "  ")
	return string(b), err
}

// element is the JSON name of an element or its negated form.
func element(name string, negated bool) string {
	if negated {
		return "Not" + name
	}
	return name
}

func statementMap(s *model.Statement) map[string]any {
	st := map[string]any{"Effect": s.Effect().String()}
	if s.Sid() != "" {
		st["Sid"] = s.Sid()
	}
	if spec, neg := s.Principal(); spec != nil {
		var p any = "*"
		if !spec.Wildcard() {
			byType := map[string][]string{}
			for _, r := range spec.Refs() {
				byType[string(r.Type)] = append(byType[string(r.Type)], r.Value)
			}
			p = byType
		}
		st[element("Principal", neg)] = p
	}
	acts, neg := s.Actions()
	st[element("Action", neg)] = acts
	if rs, negRes := s.Resources(); len(rs) > 0 {
		st[element("Resource", negRes)] = rs
	}
	if cs := s.Conditions(); len(cs) > 0 {
		cond := map[string]map[string][]string{}
		for i := range cs {
			c := &cs[i]
			if cond[c.Operator()] == nil {
				cond[c.Operator()] = map[string][]string{}
			}
			cond[c.Operator()][c.Key()] = c.Values()
		}
		st["Condition"] = cond
	}
	return st
}

// snapshotPolicy fixes an inline policy of a role, user or group of a
// snapshot or live account ("<ARN>#inline/<name>"). Any other policy of an
// account (managed, or a resource's) is a TODO naming what it is and the
// API that replaces it.
func (p *patcher) snapshotPolicy(pe *policyEdits) error {
	ownerARN, name, ok := strings.Cut(pe.doc.ID(), "#inline/")
	o, known := ownerOf(ownerARN)
	if !ok || !known {
		return todo("%s (%s)", accountPolicy(pe.doc.ID()), p.byHand(pe))
	}
	inv := &model.Inventory{Policies: []*model.AttachedPolicy{{Doc: pe.doc}}}
	changed, err := remediate.Apply(inv, pe.edits)
	if err != nil {
		return err
	}
	doc := changed.Policies[0].Doc
	pol := Policy{ID: pe.doc.ID(), OwnerKind: o.kind, OwnerName: o.name, Account: o.account, Name: name}
	if pol.Before, err = docJSON(pe.doc); err != nil {
		return err
	}
	if len(doc.Statements()) == 0 {
		pol.Note = fmt.Sprintf("no statement remains: delete the inline policy (aws iam delete-%s-policy --%s-name %s --policy-name %s)", o.kind, o.kind, o.name, name)
	} else {
		if pol.Document, err = docJSON(doc); err != nil {
			return err
		}
		pol.Note = fmt.Sprintf("apply with aws iam put-%s-policy --%s-name %s --policy-name %s --policy-document file://policy.json", o.kind, o.kind, o.name, name)
	}
	p.res.Policies = append(p.res.Policies, pol)
	return p.writeSnapshot(&o, name, doc)
}

// writeSnapshot writes the changed inline policy into the snapshot copy's
// get-account-authorization-details.json (removing it when empty).
func (p *patcher) writeSnapshot(o *owner, name string, doc *model.PolicyDocument) error {
	for _, dir := range p.opts.Snapshots {
		file := path.Join(dir, o.account, "iam", "get-account-authorization-details.json")
		sf, err := p.snapFile(file)
		if err != nil {
			return err
		}
		if sf == nil {
			continue
		}
		found, err := setInlinePolicy(sf.root, o, name, doc)
		if err != nil || !found {
			if err != nil {
				return err
			}
			continue
		}
		out, err := json.Marshal(sf.root)
		if err != nil {
			return err
		}
		if sf.index < 0 {
			sf.index = len(p.res.Snapshot)
			p.res.Snapshot = append(p.res.Snapshot, FileChange{Path: file, Before: sf.before})
		}
		out = append(out, '\n')
		p.res.Snapshot[sf.index].After = out
		return nil
	}
	return todo("the inline policy %s of %s %s is not in a snapshot of this input: apply the policy document in the account", name, o.kind, o.name)
}

// snapFile is a snapshot file as changed so far: its bytes before any
// change, its document, and its FileChange in the result (-1: none yet).
type snapFile struct {
	before []byte
	root   map[string]any
	index  int
}

// snapFile: the snapshot file as changed so far, read on first use; nil
// when the input has no such file.
func (p *patcher) snapFile(file string) (*snapFile, error) {
	if sf, ok := p.snaps[file]; ok {
		return sf, nil
	}
	data, err := p.src.Read(file)
	if err != nil {
		return nil, nil //nolint:nilerr // not in this snapshot: the caller tries the next
	}
	sf := &snapFile{before: data, index: -1}
	if jerr := json.Unmarshal(data, &sf.root); jerr != nil {
		return nil, fmt.Errorf("patch: %s: %w", file, jerr)
	}
	p.snaps[file] = sf
	return sf, nil
}

// setInlinePolicy replaces (or, with no statement left, removes) the inline
// policy name of o in an authorization-details document.
func setInlinePolicy(root map[string]any, o *owner, name string, doc *model.PolicyDocument) (bool, error) {
	details, _ := root[o.list.details].([]any)
	for _, d := range details {
		ed, _ := d.(map[string]any)
		if !o.is(ed) {
			continue
		}
		list, _ := ed[o.list.policies].([]any)
		for i, ip := range list {
			pd, _ := ip.(map[string]any)
			if pd["PolicyName"] != name {
				continue
			}
			if len(doc.Statements()) == 0 {
				ed[o.list.policies] = append(list[:i:i], list[i+1:]...)
				return true, nil
			}
			js, err := docJSON(doc)
			if err != nil {
				return false, err
			}
			var v any = js // a document stored as a JSON string stays one
			if _, isString := pd["PolicyDocument"].(string); !isString {
				_ = json.Unmarshal([]byte(js), &v)
			}
			pd["PolicyDocument"] = v
			return true, nil
		}
	}
	return false, nil
}
