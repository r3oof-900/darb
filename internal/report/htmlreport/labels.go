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
		"title":           "darb report",
		"execSummary":     "Executive summary",
		"kpiPaths":        "Attack paths",
		"kpiPosture":      "Misconfigurations",
		"kpiGaps":         "Coverage gaps",
		"kpiInputs":       "Objects collected",
		"bySeverity":      "Findings by severity",
		"findings":        "findings",
		"topActions":      "What to do first",
		"closesN":         "closes %d path(s)",
		"noAction":        "No path to close.",
		"sumNone":         "We found no way for an attacker to reach sensitive data in what was scanned.",
		"sumPaths":        "We found %d way(s) an attacker could reach sensitive data",
		"sumChanges":      ", and %d change(s) close them all.",
		"sumEnd":          ".",
		"findingsTable":   "All findings",
		"colN":            "#",
		"colSeverity":     "Severity",
		"colScore":        "Score",
		"colRule":         "Rule",
		"colRoute":        "From → to",
		"colCost":         "Fix cost",
		"noFix":           "no fix",
		"inputs":          "Scanned inputs",
		"input":           "Input",
		"source":          "Source",
		"digest":          "SHA-256",
		"noInput":         "No input was scanned.",
		"attackPaths":     "Attack paths",
		"noPath":          "No attack path.",
		"misconfig":       "Misconfigurations",
		"noMisconfig":     "No misconfiguration.",
		"intended":        "Intended access",
		"coverage":        "Coverage and gaps",
		"noGap":           "No coverage gap.",
		"notes":           "Notes",
		"kind":            "Kind",
		"where":           "Where",
		"detail":          "Detail",
		"triage":          "Triage",
		"rules":           "Appendix: rules",
		"ruleTitle":       "Title",
		"attack":          "ATT&CK",
		"plainWords":      "In plain words",
		"evidence":        "Evidence, defaults and location",
		"recommended":     "Recommended fix",
		"alternative":     "Alternative",
		"nothingScanned":  "Nothing was collected: this is not a clean result.",
		"threatAll":       "every workload may be compromised",
		"threatExposed":   "exposed entry points only",
		"failOn":          "fail on",
		"exitCode":        "exit code",
		"catalog":         "rule catalog",
		"threat":          "threat model",
		"page":            "Page",
		"cost":            "cost",
		"status":          "Status",
		"any":             "any",
		"search":          "Search",
		"shown":           "shown",
		"confirmedNote":   "confirmed unless denied, %d unconfirmed. The severity is the worst case of every unknown, whatever the status.",
		"unfixedA":        "The recommended fixes below are the cheapest cuts, not yet verified; run",
		"unfixedB":        "(or",
		"unfixedC":        ") for the verified fixes, their strategy and their patches.",
		"colPrincipal":    "Principal",
		"colAction":       "Action",
		"colResource":     "Resource",
		"generated":       "generated",
		"cluster":         "cluster",
		"accounts":        "accounts",
		"regions":         "regions",
		"suppressed":      "Suppressed",
		"until":           "until",
		"expiredSupp":     "Expired suppressions",
		"expired":         "expired",
		"reportedAgain":   ", the finding is reported again",
		"baseline":        "Baseline",
		"baselineLine":    "%d new, %d unchanged, %d resolved.",
		"colEdge":         "Edge",
		"colSide":         "Side",
		"colWhat":         "What",
		"colStepCost":     "Cost",
		"decide":          "decide",
		"noChange":        "(no change)",
		"change":          "change",
		"revokeWarn":      "removes an explicit grant: confirm it is not needed",
		"aiBadge":         "AI-generated",
		"templateBadge":   "template",
		"theAttack":       "The attack:",
		"theFix":          "The fix:",
		"confidenceNote":  "Confidence %s: the severity is the worst case of the unknowns below.",
		"undecided":       "Undecided",
		"worstCase":       "Worst-case path (scores higher, less certain)",
		"defaults":        "Relies on documented defaults",
		"evidenceH":       "Evidence",
		"at":              "At",
		"fingerprint":     "Fingerprint",
		"noFixWarn":       "No fix within the configured constraints (intended access, uncuttable edges).",
		"resolveFirst":    "Resolve first",
		"resolveFirstWhy": "The cheapest fix rests on unknowns: decide them (no change), then rescan; the fix may need more steps once they are known.",
		"knownAlt":        "Known alternative, to apply now",
		"pendingA":        "Resolve first (no change):",
		"pendingB":        "; the fix may need more steps once they are known.",
		"noChangeGen":     "No change could be generated:",
		"otherOptions":    "Other options",
		"cheapestCut":     "The cheapest cut, not yet verified",
		"howChosen":       "How this fix was chosen",
		"howChosenWhy":    "The cheapest set of changes that breaks every path of this finding (cost %d); remediation status: %s.",
		"remPending":      "partial, pending resolution",
		"remComplete":     "complete",
		"otherSides":      "Other sides of these edges",
		"altNoShare":      "Alternative (shares no edge with the cheapest)",
		"sharedA":         "Shared fix: one change to",
		"sharedB":         "breaks several of these edges.",
		"alsoFixes":       "Also fixes:",
		"noChangeBreaks":  "No change breaks:",
		"theGrantIn":      "the grant in",
		"oneChangeEdges":  "one change, edges",
		"edge":            "edge",
		"mitigationWarn":  "mitigation: blocks this path only; the broad grant remains",
		"suggestion":      "suggestion, not verified",
		"notApplied":      "not applied by",
		"verMem":          "verified in memory",
		"notVerMem":       "not verified in memory",
		"verFiles":        "verified on patched files",
		"notVerFiles":     "not verified on patched files",
		"patch":           "Patch",
		"policy":          "Policy",
	},
	"ar": {
		"title":           "تقرير darb",
		"execSummary":     "الملخص التنفيذي",
		"kpiPaths":        "مسارات هجوم",
		"kpiPosture":      "أخطاء إعداد",
		"kpiGaps":         "فجوات تغطية",
		"kpiInputs":       "عناصر جُمعت",
		"bySeverity":      "النتائج حسب الخطورة",
		"findings":        "النتائج",
		"topActions":      "ابدأ بهذا",
		"closesN":         "يغلق %d مسار",
		"noAction":        "لا مسار لإغلاقه.",
		"sumNone":         "لم نجد أي طريقة يصل بها مهاجم إلى بيانات حساسة فيما فُحص.",
		"sumPaths":        "وجدنا %d طريقة يستطيع بها مهاجم الوصول إلى بيانات حساسة",
		"sumChanges":      "، و%d تغيير فقط يغلقها كلها.",
		"sumEnd":          ".",
		"findingsTable":   "كل النتائج",
		"colN":            "#",
		"colSeverity":     "الخطورة",
		"colScore":        "الدرجة",
		"colRule":         "القاعدة",
		"colRoute":        "من ← إلى",
		"colCost":         "كلفة الإصلاح",
		"noFix":           "لا إصلاح",
		"inputs":          "المدخلات المفحوصة",
		"input":           "المدخل",
		"source":          "المصدر",
		"digest":          "SHA-256",
		"noInput":         "لم يُفحص أي مدخل.",
		"attackPaths":     "مسارات الهجوم",
		"noPath":          "لا مسار هجوم.",
		"misconfig":       "أخطاء الإعداد",
		"noMisconfig":     "لا خطأ إعداد.",
		"intended":        "الوصول المقصود",
		"coverage":        "التغطية والفجوات",
		"noGap":           "لا فجوة في التغطية.",
		"notes":           "ملاحظات",
		"kind":            "النوع",
		"where":           "الموضع",
		"detail":          "التفاصيل",
		"triage":          "الفرز",
		"rules":           "ملحق: القواعد",
		"ruleTitle":       "العنوان",
		"attack":          "ATT&CK",
		"plainWords":      "بكلمات بسيطة",
		"evidence":        "الأدلة والقيم الافتراضية والموضع",
		"recommended":     "الإصلاح المقترح",
		"alternative":     "البديل",
		"nothingScanned":  "لم يُجمع شيء: هذه ليست نتيجة نظيفة.",
		"threatAll":       "قد يُخترق أي حمل عمل",
		"threatExposed":   "نقاط الدخول المكشوفة فقط",
		"failOn":          "الفشل عند",
		"exitCode":        "رمز الخروج",
		"catalog":         "كتالوج القواعد",
		"threat":          "نموذج التهديد",
		"page":            "صفحة",
		"cost":            "الكلفة",
		"status":          "الحالة",
		"any":             "الكل",
		"search":          "بحث",
		"shown":           "معروضة",
		"confirmedNote":   "مؤكدة ما لم تُمنع، و%d غير مؤكدة. الخطورة هي أسوأ حالة لكل مجهول، أياً كانت الحالة.",
		"unfixedA":        "الإصلاحات المقترحة أدناه هي أرخص القطع، ولم يُتحقق منها بعد؛ شغّل",
		"unfixedB":        "(أو",
		"unfixedC":        ") للحصول على الإصلاحات المتحقق منها واستراتيجيتها وتصحيحاتها.",
		"colPrincipal":    "الجهة",
		"colAction":       "الإجراء",
		"colResource":     "المورد",
		"generated":       "أُنشئ في",
		"cluster":         "العنقود",
		"accounts":        "الحسابات",
		"regions":         "المناطق",
		"suppressed":      "المستثناة",
		"until":           "حتى",
		"expiredSupp":     "استثناءات منتهية",
		"expired":         "انتهى في",
		"reportedAgain":   "، والنتيجة تُبلَّغ من جديد",
		"baseline":        "خط الأساس",
		"baselineLine":    "جديدة: %d، دون تغيير: %d، محلولة: %d.",
		"colEdge":         "الحافة",
		"colSide":         "الجهة",
		"colWhat":         "التغيير",
		"colStepCost":     "الكلفة",
		"decide":          "احسم",
		"noChange":        "(دون تغيير)",
		"change":          "غيّر",
		"revokeWarn":      "يزيل صلاحية صريحة: تأكد أنها غير مطلوبة",
		"aiBadge":         "مولّد بالذكاء الاصطناعي",
		"templateBadge":   "قالب",
		"theAttack":       "الهجوم:",
		"theFix":          "الإصلاح:",
		"confidenceNote":  "الثقة %s: الخطورة هي أسوأ حالة للمجاهيل أدناه.",
		"undecided":       "غير محسوم",
		"worstCase":       "مسار أسوأ حالة (درجته أعلى، ويقينه أقل)",
		"defaults":        "يعتمد على قيم افتراضية موثّقة",
		"evidenceH":       "الأدلة",
		"at":              "في",
		"fingerprint":     "البصمة",
		"noFixWarn":       "لا إصلاح ضمن القيود المضبوطة (الوصول المقصود، والحواف التي لا تُقطع).",
		"resolveFirst":    "احسم أولاً",
		"resolveFirstWhy": "أرخص إصلاح يعتمد على مجاهيل: احسمها (دون تغيير)، ثم أعد الفحص؛ قد يحتاج الإصلاح خطوات أخرى بعد معرفتها.",
		"knownAlt":        "بديل معروف، يُطبَّق الآن",
		"pendingA":        "احسم أولاً (دون تغيير):",
		"pendingB":        "؛ قد يحتاج الإصلاح خطوات أخرى بعد معرفتها.",
		"noChangeGen":     "تعذّر توليد تغيير:",
		"otherOptions":    "خيارات أخرى",
		"cheapestCut":     "أرخص قطع، ولم يُتحقق منه بعد",
		"howChosen":       "كيف اختير هذا الإصلاح",
		"howChosenWhy":    "أرخص مجموعة تغييرات تقطع كل مسارات هذه النتيجة (الكلفة %d)؛ حالة المعالجة: %s.",
		"remPending":      "جزئية، بانتظار الحسم",
		"remComplete":     "مكتملة",
		"otherSides":      "الجهات الأخرى لهذه الحواف",
		"altNoShare":      "بديل (لا يشترك في أي حافة مع الأرخص)",
		"sharedA":         "إصلاح مشترك: تغيير واحد في",
		"sharedB":         "يقطع عدة حواف من هذه.",
		"alsoFixes":       "يصلح أيضاً:",
		"noChangeBreaks":  "لا تغيير يقطع:",
		"theGrantIn":      "الصلاحية في",
		"oneChangeEdges":  "تغيير واحد، الحواف",
		"edge":            "الحافة",
		"mitigationWarn":  "تخفيف: يمنع هذا المسار فقط؛ والصلاحية الواسعة باقية",
		"suggestion":      "اقتراح، غير متحقق منه",
		"notApplied":      "لا يطبّقه",
		"verMem":          "متحقق منه في الذاكرة",
		"notVerMem":       "غير متحقق منه في الذاكرة",
		"verFiles":        "متحقق منه على الملفات المعدّلة",
		"notVerFiles":     "غير متحقق منه على الملفات المعدّلة",
		"patch":           "التصحيح",
		"policy":          "السياسة",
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
