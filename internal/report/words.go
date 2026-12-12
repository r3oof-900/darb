package report

import "github.com/r3oof-900/darb/pkg/schema"

// The values a report prints as words (a fix's kind and side, a strategy,
// a status, a confidence, a coverage note's kind), in each --lang; the panel says the same (its
// i18n.js sides and kindsFix). English prints the value itself, as before.
//
//nolint:gosec // G101: words for a fix's side ("credential"), not credentials.
var valueWords = map[string]map[string]map[string]string{
	"ar": {
		"kind":       {"narrow": "تضييق", "revoke": "إلغاء", "resolve": "حسم"},
		"verb":       {"narrow": "ضيّق", "revoke": "ألغِ", "resolve": "احسم"},
		"side":       {"identity": "هوية", "resource": "مورد", "trust": "ثقة", "credential": "اعتماد", "boundary": "حدود الصلاحيات", "rbac": "RBAC", "workload": "حمل العمل", "mapping": "الربط", "node": "العقدة", "exposure": "الانكشاف"},
		"strategy":   {"root-cause": "معالجة السبب", "mitigation": "تخفيف"},
		"status":     {"confirmed": "مؤكدة", "confirmed_unless_denied": "مؤكدة ما لم تُمنع", "unconfirmed": "غير مؤكدة"},
		"confidence": {"high": "عالية", "medium": "متوسطة", "low": "منخفضة"},
		"note":       {"not-modelled": "غير مُنمذَج", "scan-time": "وقت الفحص"},
	},
}

// Word is value in lang's words (group: kind, verb, side, strategy,
// status or confidence); the value itself when lang has no word for it.
func Word(lang, group, value string) string {
	if w := valueWords[lang][group][value]; w != "" {
		return w
	}
	return value
}

// The isolates below are intended, not Trojan Source (see SECURITY.md, Scope).

// Isolate keeps s left to right inside a sentence of either direction:
// a path "a → b", an identifier (first-strong isolate ... pop directional
// isolate, U+2068 ... U+2069). It is invisible.
func Isolate(s string) string { return "\u2068" + s + "\u2069" }

// IsolateLTR keeps s left to right whatever it starts with (left-to-right
// isolate ... pop directional isolate, U+2066 ... U+2069): a path whose
// arrow must point from its entry to its crown jewel in Arabic too.
func IsolateLTR(s string) string { return "\u2066" + s + "\u2069" }

// ExplanationLabel says what wrote an explanation (a model, or the
// template), in lang.
func ExplanationLabel(lang string, e *schema.Explanation) string {
	if lang != "ar" {
		return e.Label()
	}
	if e.AIGenerated {
		return "شرح مولّد بالذكاء الاصطناعي (" + e.Model + "؛ لا يغيّر الحكم ولا الدرجة ولا الإصلاح)"
	}
	return "شرح من القالب، ليس بالذكاء الاصطناعي (" + e.Note + ")"
}
