package htmlreport

import (
	"fmt"
	"strings"

	"github.com/r3oof-900/darb/pkg/schema"
)

// labels: the report's own words in each language (--lang); the report's
// values (names, policies, details) are never translated.
var labels = map[string]map[string]string{
	"en": {
		"title":          "darb report",
		"execSummary":    "Executive summary",
		"kpiPaths":       "Attack paths",
		"kpiPosture":     "Misconfigurations",
		"kpiGaps":        "Coverage gaps",
		"kpiInputs":      "Objects collected",
		"bySeverity":     "Findings by severity",
		"findings":       "findings",
		"topActions":     "What to do first",
		"closesN":        "closes %d path(s)",
		"noAction":       "No path to close.",
		"sumNone":        "We found no way for an attacker to reach sensitive data in what was scanned.",
		"sumPaths":       "We found %d way(s) an attacker could reach sensitive data",
		"sumChanges":     ", and %d change(s) close them all.",
		"sumEnd":         ".",
		"findingsTable":  "All findings",
		"colN":           "#",
		"colSeverity":    "Severity",
		"colScore":       "Score",
		"colRule":        "Rule",
		"colRoute":       "From → to",
		"colCost":        "Fix cost",
		"noFix":          "no fix",
		"inputs":         "Scanned inputs",
		"input":          "Input",
		"source":         "Source",
		"digest":         "SHA-256",
		"noInput":        "No input was scanned.",
		"attackPaths":    "Attack paths",
		"noPath":         "No attack path.",
		"misconfig":      "Misconfigurations",
		"noMisconfig":    "No misconfiguration.",
		"intended":       "Intended access",
		"coverage":       "Coverage and gaps",
		"noGap":          "No coverage gap.",
		"notes":          "Notes",
		"kind":           "Kind",
		"where":          "Where",
		"detail":         "Detail",
		"triage":         "Triage",
		"rules":          "Appendix: rules",
		"ruleTitle":      "Title",
		"attack":         "ATT&CK",
		"plainWords":     "In plain words",
		"evidence":       "Evidence, defaults and location",
		"recommended":    "Recommended fix",
		"alternative":    "Alternative",
		"nothingScanned": "Nothing was collected: this is not a clean result.",
		"threatAll":      "every workload may be compromised",
		"threatExposed":  "exposed entry points only",
		"failOn":         "fail on",
		"exitCode":       "exit code",
		"catalog":        "rule catalog",
		"threat":         "threat model",
		"page":           "Page",
		"cost":           "cost",
		"status":         "Status",
		"any":            "any",
		"search":         "Search",
		"shown":          "shown",
		"confirmedNote":  "confirmed unless denied, %d unconfirmed. The severity is the worst case of every unknown, whatever the status.",
	},
	"ar": {
		"title":          "تقرير darb",
		"execSummary":    "الملخص التنفيذي",
		"kpiPaths":       "مسارات هجوم",
		"kpiPosture":     "أخطاء إعداد",
		"kpiGaps":        "فجوات تغطية",
		"kpiInputs":      "عناصر جُمعت",
		"bySeverity":     "النتائج حسب الخطورة",
		"findings":       "النتائج",
		"topActions":     "ابدأ بهذا",
		"closesN":        "يغلق %d مسار",
		"noAction":       "لا مسار لإغلاقه.",
		"sumNone":        "لم نجد أي طريقة يصل بها مهاجم إلى بيانات حساسة فيما فُحص.",
		"sumPaths":       "وجدنا %d طريقة يستطيع بها مهاجم الوصول إلى بيانات حساسة",
		"sumChanges":     "، و%d تغيير فقط يغلقها كلها.",
		"sumEnd":         ".",
		"findingsTable":  "كل النتائج",
		"colN":           "#",
		"colSeverity":    "الخطورة",
		"colScore":       "الدرجة",
		"colRule":        "القاعدة",
		"colRoute":       "من ← إلى",
		"colCost":        "كلفة الإصلاح",
		"noFix":          "لا إصلاح",
		"inputs":         "المدخلات المفحوصة",
		"input":          "المدخل",
		"source":         "المصدر",
		"digest":         "SHA-256",
		"noInput":        "لم يُفحص أي مدخل.",
		"attackPaths":    "مسارات الهجوم",
		"noPath":         "لا مسار هجوم.",
		"misconfig":      "أخطاء الإعداد",
		"noMisconfig":    "لا خطأ إعداد.",
		"intended":       "الوصول المقصود",
		"coverage":       "التغطية والفجوات",
		"noGap":          "لا فجوة في التغطية.",
		"notes":          "ملاحظات",
		"kind":           "النوع",
		"where":          "الموضع",
		"detail":         "التفاصيل",
		"triage":         "الفرز",
		"rules":          "ملحق: القواعد",
		"ruleTitle":      "العنوان",
		"attack":         "ATT&CK",
		"plainWords":     "بكلمات بسيطة",
		"evidence":       "الأدلة والقيم الافتراضية والموضع",
		"recommended":    "الإصلاح المقترح",
		"alternative":    "البديل",
		"nothingScanned": "لم يُجمع شيء: هذه ليست نتيجة نظيفة.",
		"threatAll":      "قد يُخترق أي حمل عمل",
		"threatExposed":  "نقاط الدخول المكشوفة فقط",
		"failOn":         "الفشل عند",
		"exitCode":       "رمز الخروج",
		"catalog":        "كتالوج القواعد",
		"threat":         "نموذج التهديد",
		"page":           "صفحة",
		"cost":           "الكلفة",
		"status":         "الحالة",
		"any":            "الكل",
		"search":         "بحث",
		"shown":          "معروضة",
		"confirmedNote":  "مؤكدة ما لم تُمنع، و%d غير مؤكدة. الخطورة هي أسوأ حالة لكل مجهول، أياً كانت الحالة.",
	},
}

// sevWords: the severities in words.
var sevWords = map[string]map[string]string{
	"en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"},
	"ar": {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "info": "معلومة"},
}

// isolate: a name kept left to right inside a sentence of either
// direction (first-strong isolate ... pop directional isolate).
func isolate(s string) string { return string(rune(0x2068)) + s + string(rune(0x2069)) }

// whoWords and whatWords: a path's start and crown jewel, by node kind.
var whoWords = map[string]map[string]string{
	"en": {"k8s:workload": "The workload %s", "k8s:serviceaccount": "The service account %s", "aws:iam:role": "The role %s", "aws:iam:user": "The user %s", "aws:ec2:instance": "The instance %s", "net:internet": "Anyone on the internet", "aws:anonymous": "Anyone, without signing in,"},
	"ar": {"k8s:workload": "حمل العمل %s", "k8s:serviceaccount": "حساب الخدمة %s", "aws:iam:role": "الدور %s", "aws:iam:user": "المستخدم %s", "aws:ec2:instance": "الخادم %s", "net:internet": "أي أحد على الإنترنت", "aws:anonymous": "أي أحد دون تسجيل دخول"},
}

//nolint:gosec // G101: sentence templates that name a secret, not credentials.
var whatWords = map[string]map[string]string{
	"en": {"aws:secretsmanager:secret": "%s can read the secret %s", "k8s:secret": "%s can read the secret %s", "aws:s3:bucket": "%s can read the data in %s", "aws:kms:key": "%s can use the encryption key %s", "aws:ssm:parameter": "%s can read the parameter %s", "": "%s can reach %s"},
	"ar": {"aws:secretsmanager:secret": "%s يستطيع قراءة السر %s", "k8s:secret": "%s يستطيع قراءة السر %s", "aws:s3:bucket": "%s يستطيع قراءة البيانات في %s", "aws:kms:key": "%s يستطيع استخدام مفتاح التشفير %s", "aws:ssm:parameter": "%s يستطيع قراءة المعامل %s", "": "%s يستطيع الوصول إلى %s"},
}

var viaWords = map[string]string{"en": " through %s", "ar": " عن طريق %s"}

// sentence: a path finding in one plain sentence, from fixed templates
// (the page's simple view says the same); "" for a setting (its title is
// already plain).
func sentence(lang string, f *schema.Finding) string {
	if f.Kind != "path" || len(f.Hops) == 0 {
		return ""
	}
	first, last := f.Hops[0], f.Hops[len(f.Hops)-1]
	who := whoWords[lang][first.FromKind]
	if who == "" {
		who = "%s"
	}
	if strings.Contains(who, "%s") {
		who = fmt.Sprintf(who, isolate(short(first.From)))
	}
	what := whatWords[lang][last.ToKind]
	if what == "" {
		what = whatWords[lang][""]
	}
	s := fmt.Sprintf(what, who, isolate(short(last.To)))
	var mids []string
	for _, h := range f.Hops[:len(f.Hops)-1] {
		name := short(h.To)
		if (h.ToKind == "k8s:serviceaccount" || h.ToKind == "aws:iam:role") && len(mids) < 2 && name != short(first.From) {
			mids = append(mids, isolate(name))
		}
	}
	if len(mids) > 0 {
		s += fmt.Sprintf(viaWords[lang], strings.Join(mids, ", "))
	}
	return s
}
