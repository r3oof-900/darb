package htmlreport

import (
	"fmt"
	"html/template"
	"strings"

	"github.com/r3oof-900/darb/internal/report"
	"github.com/r3oof-900/darb/pkg/schema"
)

// pathsFound: "3 paths found." (en), or its Arabic, in a finding.
func pathsFound(lang string, n int, truncated bool) string {
	if lang == "ar" {
		s := fmt.Sprintf("المسارات الموجودة: %d", n)
		if truncated {
			s += " (مقتطعة: توجد مسارات أخرى)"
		}
		return s + "."
	}
	s := plural(n, "path", "paths") + " found"
	if truncated {
		s += " (truncated: more exist)"
	}
	return s + "."
}

// coverageLine: what was collected and the graph, in one line.
func coverageLine(lang string, r *schema.Report) string {
	c := r.Coverage
	if lang == "ar" {
		return fmt.Sprintf("العناصر المجموعة: %d؛ فجوات التغطية: %d (%d فوق الحد المسموح)؛ الرسم: العقد %d، والحواف %d، وأزواج المدخل والهدف %d.",
			c.Collected, len(c.Gaps), c.GapsOverTolerance, r.Graph.Nodes, r.Graph.Edges, r.Graph.Pairs)
	}
	return fmt.Sprintf("%s collected; %s (%d over tolerance); graph: %s, %s, %s.",
		plural(c.Collected, "object", "objects"), plural(len(c.Gaps), "coverage gap", "coverage gaps"), c.GapsOverTolerance,
		plural(r.Graph.Nodes, "node", "nodes"), plural(r.Graph.Edges, "edge", "edges"), plural(r.Graph.Pairs, "entry–jewel pair", "entry–jewel pairs"))
}

// nodeTypesAR: a path diagram's node types in Arabic (nodeTypes' words).
//
//nolint:gosec // G101: node type words ("secret"), not credentials.
var nodeTypesAR = map[string]string{
	"workload": "حمل عمل", "service account": "حساب خدمة", "Kubernetes user": "مستخدم Kubernetes", "Kubernetes group": "مجموعة Kubernetes",
	"Kubernetes Secret": "سر Kubernetes", "IAM role": "دور IAM", "role, any permission": "دور، أي صلاحية", "IAM user": "مستخدم IAM",
	"KMS key": "مفتاح KMS", "S3 bucket": "حاوية S3", "secret": "سر", "SSM parameter": "معامل SSM", "anyone": "أي أحد", "internet": "الإنترنت",
}

// localize: d's words in lang (its node types and its label); the names
// and edges stay as they are.
func localize(lang string, d *diagram) *diagram {
	if d == nil || lang != "ar" {
		return d
	}
	for i := range d.Nodes {
		if w := nodeTypesAR[d.Nodes[i].Type]; w != "" {
			d.Nodes[i].Type = w
		}
	}
	// The English label's count is the path's own (branches are not in it).
	var edges int
	if _, err := fmt.Sscanf(d.Label, "path of %d edges", &edges); err == nil && len(d.Nodes) > 0 {
		d.Label = fmt.Sprintf("مسار عدد حوافه %d، من %s إلى %s", edges, d.Nodes[0].Full, d.Nodes[len(d.Nodes)-1].Full)
	}
	return d
}

// wordFuncs: the template's words for a finding's details in lang (its
// labels are langFuncs' t and tf).
func wordFuncs(lang string) template.FuncMap {
	l := labels[lang]
	return template.FuncMap{
		"tf": func(k string, a ...any) string { return fmt.Sprintf(l[k], a...) },
		"w":  func(group, v string) string { return report.Word(lang, group, v) },
		// act: a fix step's verb (resolve: decide).
		"act": func(kind string) string {
			if lang == "en" && kind == "resolve" {
				return "decide"
			}
			return report.Word(lang, "verb", kind)
		},
		"side": func(s string) string {
			if lang == "ar" {
				return "جهة " + report.Word(lang, "side", s)
			}
			return s + " side"
		},
		"statusw": func(s string) string {
			if lang == "ar" {
				return report.Word(lang, "status", s)
			}
			return strings.ReplaceAll(s, "_", " ")
		},
		// statusbadge: a finding's status, but confirmed (the default).
		"statusbadge": func(s string) string {
			if s != "confirmed_unless_denied" && s != "unconfirmed" {
				return ""
			}
			if lang == "ar" {
				return report.Word(lang, "status", s)
			}
			return strings.ToUpper(strings.ReplaceAll(s, "_", " "))
		},
		"sevbadge": func(s string) string {
			if lang == "ar" {
				return sevWords[lang][s]
			}
			return strings.ToUpper(s)
		},
		"sevlow": func(s string) string {
			if lang == "ar" {
				return sevWords[lang][s]
			}
			return s
		},
		"pathsfound":   func(n int, truncated bool) string { return pathsFound(lang, n, truncated) },
		"covline":      func(r *schema.Report) string { return coverageLine(lang, r) },
		"explainLabel": func(e *schema.Explanation) string { return report.ExplanationLabel(lang, e) },
		"layout": func(hs []schema.Hop, branches [][]schema.Hop) *diagram {
			return localize(lang, layout(hs, branches))
		},
		"tn":  func(k string, n int) string { return fmt.Sprintf(l[k], n) },
		"sev": func(s string) string { return sevWords[lang][s] },
	}
}
