package app

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/rules"
)

// The pruning of dominated escalations (access/dominated.go, item 25)
// must change no result: on every golden and on random changes to them,
// the analysis with and without it has the same findings, fingerprints,
// scores, statuses, paths, worst cases, cuts and costs. Any difference is
// a bug. The paths found and the truncation may differ: fewer edges list
// fewer paths.

type outcome struct {
	Rule, Severity, Status, Confidence        string
	Score                                     int
	Path, WorstCase, Chokepoints, Alternative []string
	CutCost                                   int64
	NoFix                                     bool
	Fix, OtherSide, AlternativeDetail         []rules.FixStep
	Uncuttable                                []rules.UncuttableEdge
}

func outcomes(a *Analysis) map[string]outcome {
	out := map[string]outcome{}
	for i := range a.Findings {
		f := &a.Findings[i]
		out[f.Fingerprint] = outcome{
			Rule: f.Rule, Severity: f.Factors.Severity, Status: f.Status, Confidence: f.Confidence, Score: f.Factors.Score,
			Path: f.Path, WorstCase: f.WorstCasePath, Chokepoints: f.Chokepoints, Alternative: f.Alternative,
			CutCost: f.CutCost, NoFix: f.NoFix, Fix: f.Fix, OtherSide: f.OtherSideFix, AlternativeDetail: f.AlternativeDetail,
			Uncuttable: f.Uncuttable,
		}
	}
	return out
}

// samePruned: the analysis with and without the pruning agree.
func samePruned(t interface {
	Fatalf(string, ...any)
	Fatal(...any)
}, name string, lv loadedVariant, edit func(*Loaded),
) {
	pruned := analyzed(t, lv, edit, nil)
	kept := analyzed(t, lv, func(l *Loaded) {
		if edit != nil {
			edit(l)
		}
		l.unoptimized = true
	}, nil)
	a, b := outcomes(pruned), outcomes(kept)
	if len(a) != len(b) {
		t.Fatalf("%s: %d findings pruned, %d kept", name, len(a), len(b))
	}
	for fp := range b {
		x := b[fp]
		y, ok := a[fp]
		if !ok {
			t.Fatalf("%s: finding %s %v is lost by the pruning", name, x.Rule, x.Path)
		}
		wx, _ := json.Marshal(x)
		wy, _ := json.Marshal(y)
		if !bytes.Equal(wx, wy) {
			t.Fatalf("%s: the pruning changes a finding:\nkept   %s\npruned %s", name, wx, wy)
		}
	}
}

func TestPruningChangesNoGolden(t *testing.T) {
	t.Parallel()
	variants := propertyVariants(t)
	loaded := loadVariants(t, variants)
	for _, v := range variants {
		samePruned(t, v, loaded[v], nil)
	}
}

// adminPolicy: Allow "*" on "*", unconditional: its holder is a real admin.
func adminPolicy(t interface{ Fatal(...any) }, id string) *model.PolicyDocument {
	d, err := model.NewPolicyDocument(&model.PolicyInput{ID: id, Kind: model.PolicyIdentity, Statements: []*model.StatementInput{
		{Effect: model.EffectAllow, Action: []string{"*"}, Resource: []string{"*"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Random changes: one or two principals of a golden become real admins.
func TestPruningChangesNoRandomCase(t *testing.T) {
	t.Parallel()
	variants := slices.DeleteFunc(propertyVariants(t), func(v string) bool { return v == "34_shortest_paths/vulnerable" })
	loaded := loadVariants(t, variants)
	rapid.Check(t, func(rt *rapid.T) {
		v := rapid.SampledFrom(variants).Draw(rt, "scenario")
		lv := loaded[v]
		var who []*model.Principal
		for _, p := range lv.l.Inventory.Principals {
			if p.Kind() == model.KindIAMRole || p.Kind() == model.KindIAMUser {
				who = append(who, p)
			}
		}
		if len(who) == 0 {
			rt.Skip("no role or user")
		}
		admins := rapid.SliceOfNDistinct(rapid.SampledFrom(who), 1, min(2, len(who)), func(p *model.Principal) model.ID { return p.ID() }).Draw(rt, "admins")
		var buckets []string
		for _, r := range lv.l.Inventory.Resources {
			if r.Kind() == model.KindS3Bucket {
				buckets = append(buckets, r.ARN())
			}
		}
		// Review of the context cache: one principal, one action, one
		// region, resources that differ in encryption context or tags.
		conditioned := len(buckets) > 0 && rapid.Bool().Draw(rt, "conditions")
		docs := make([]*model.PolicyDocument, len(admins)) // drawn once: the edit runs for both analyses
		for i := range admins {
			docs[i] = adminPolicy(rt, "darb-test-admin-"+string(rune('a'+i)))
			if conditioned {
				docs[i] = conditionedPolicy(rt, "darb-test-conditions-"+string(rune('a'+i)), rapid.SampledFrom(buckets).Draw(rt, "bucket"))
			}
		}
		samePruned(rt, v, lv, func(l *Loaded) {
			pols := slices.Clone(l.Inventory.Policies)
			for i, p := range admins {
				pols = append(pols, &model.AttachedPolicy{Target: p.ID(), Doc: docs[i]})
			}
			l.Inventory.Policies = pols
		})
	})
}

// conditionedPolicy: reads only of resources tagged DataClass=pii, decrypts
// only under one bucket's encryption context.
func conditionedPolicy(t interface{ Fatal(...any) }, id, bucket string) *model.PolicyDocument {
	d, err := model.NewPolicyDocument(&model.PolicyInput{ID: id, Kind: model.PolicyIdentity, Statements: []*model.StatementInput{
		{
			Effect: model.EffectAllow, Action: []string{"s3:GetObject"}, Resource: []string{"*"},
			Conditions: []model.Condition{model.NewCondition("StringEquals", "aws:ResourceTag/DataClass", []string{"pii"})},
		},
		{
			Effect: model.EffectAllow, Action: []string{"kms:Decrypt"}, Resource: []string{"*"},
			Conditions: []model.Condition{model.NewCondition("StringEquals", "kms:EncryptionContext:aws:s3:arn", []string{bucket})},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}
