// The page's two languages and two themes. The choice is kept in
// localStorage (this origin only); Arabic sets dir="rtl" on the whole page.

const STRINGS = {
  en: {
    overview: "Overview",
    findings: "Findings",
    fixes: "Fixes",
    scans: "Scans",
    soon: "Coming soon",
    run: "New scan",
    dark: "Dark",
    light: "Light",
    themeLabel: "Theme",
    language: "Language",
    local: "Runs locally · nothing leaves this machine",
    sources: "CONNECTED SOURCES",
    noSource: "No live source yet: start a New scan.",
    search: "Search…",
    alerts: "Alerts",
    alertsN: "Alerts: {n} critical",
    connecting: "Connecting…",
    liveScan: "Live scan",
    activity: "Live activity",
    logEmpty: "Events appear here while a scan runs.",
    scanning: "Scanning",
    complete: "Scan complete · {n} paths",
    viewPaused: "View paused · the scan goes on",
    failed: "Scan failed",
    cancelled: "Scan cancelled",
    idle: "No live scan yet",
    idleHint: "Choose an AWS profile, regions and Kubernetes contexts, and follow the scan here as it runs.",
    idleHintOff: "Live scans are not available on this server.",
    live: "LIVE",
    done: "DONE",
    pausedTag: "PAUSED",
    failedTag: "FAILED",
    cancelledTag: "CANCELLED",
    readyTag: "READY",
    pause: "Pause",
    resume: "Resume",
    cancel: "Cancel",
    cancelling: "Cancelling…",
    scanningNow: "Scanning…",
    svcDone: "done",
    svcGaps: "done · gaps",
    calls: "{calls} calls · {failed} failed",
    phase_connect: "Connecting",
    phase_collect: "Collecting",
    phase_analyze: "Finding paths",
    phase_report: "Writing the report",
    log_service_done: "{where}: done",
    log_service_failed_calls: "{where}: done, with failed calls (coverage gaps in the report)",
    log_call_failed: "{where}: {api} failed",
    log_scan_cancelled: "The scan was cancelled; the report loaded before stays.",
    log_scan_failed: "The scan failed",
    log_logs_dropped: "{count} more log lines were not kept (the first {kept} are)",
    logPath: "Path found: {path}",
    logComplete: "Scan complete · {n} paths",
    statusRunning: "Live scan running · {sources}",
    statusPaused: "View paused · the scan goes on",
    statusLoaded: "Report loaded · {n} findings",
    statusNone: "No scan loaded",
    noReport: "No scan loaded: run a live scan, or start darb serve --snapshot DIR.",
    openLink: "Open the link darb serve printed. Each link works once: for a new one, press Enter in the terminal where darb serve runs.",
    map: "Path map",
    mapHint: "Click any node or path to trace it",
    legendVuln: "Exploitable",
    legendOk: "Intended access",
    showTop: "All top paths",
    noPaths: "No attack paths in this scan.",
    top: "Most dangerous paths",
    fixThis: "Fix this path",
    verified: "Verified",
    cost: "Cost",
    closes: "Closes",
    closesN: "{n} paths",
    closesFew: "{n} paths",
    closesTwo: "2 paths",
    closesOne: "1 path",
    exportFix: "Preview & export fix",
    exportOff: "Exports are off: start darb serve with --out DIR (an existing directory only you can write to) to export a fix's files.",
    exportNoFix: "This path has no fix to export.",
    exportHint: "Preview the fix's files, then write them into a new folder of {dir}. darb runs nothing.",
    exportTitle: "Preview & export fix",
    exportNothingRuns: "darb writes files only. It runs nothing: you read them, then run aws.sh yourself.",
    exportLoading: "Building the files…",
    exportClose: "Close",
    exportWrite: "Write the files",
    exportSnapshot: "SNAPSHOT",
    exportLive: "LIVE SCAN",
    exportCollected: "Built on data collected {time}",
    exportCheckBefore: "Check that the current state matches before/ before running: each step reads the account's document and stops if it differs.",
    exportModelOnly: "Verified in darb's model only: a live scan has no files to patch and rescan.",
    exportRevokes: "This fix removes a grant (a revoke, or a policy deleted). Confirm that nothing needs it.",
    exportAckRevoke: "I confirm this fix removes a grant, and that the grant is not needed.",
    exportShowFiles: "Show the files",
    exportWithCommands: "Steps with commands in aws.sh ({n})",
    exportByHand: "Steps by hand in plan.md ({n})",
    exportTagCmd: "COMMAND",
    exportTagManual: "BY HAND",
    exportNone: "None.",
    exportFiles: "The files ({n}), whole",
    exportLines: "{n} lines",
    exportAckData: "I read the files and know they are built on data from {time}",
    exportAckModelOnly: "I know this fix is verified in darb's model only.",
    exportWhere: "They go into a new folder of {dir}; nothing is overwritten.",
    exportExpires: "This preview can be written once, until {time}.",
    exportExpired: "This preview expired or was already written.",
    exportAgain: "Preview again",
    exportDone: "Written. darb ran nothing.",
    exportRunHint: "Read plan.md, then run aws.sh with bash yourself, with the profile it names. plan.md says how to undo each step.",
    exportUnknownTime: "an unknown time",
    safety: "No file is written until you confirm. darb runs nothing.",
    noFix: "No fix within the constraints: see the alternatives with darb explain.",
    fixNarrow: "Narrow {policy}",
    fixRevoke: "Revoke {policy}",
    fixResolve: "Decide: {resolve}",
    fixMore: "+{n} more changes",
    lanes: ["ENTRY POINTS", "IDENTITIES", "ACCESS", "CROWN JEWELS"],
    kinds: { entry: "Entry point", identity: "Identity", access: "Access", jewel: "Crown jewel" },
    inPaths: "on {n} paths",
    inPath: "on 1 path",
    kpiPaths: "Attack paths",
    kpiPathsAll: "All confirmed",
    kpiPathsSome: "{n} unconfirmed",
    kpiCrit: "Critical",
    kpiCritSome: "Fix today",
    kpiCritNone: "None critical",
    kpiChanges: "Changes that close paths",
    kpiChangesNote: "Out of {n} findings",
    kpiGaps: "Coverage gaps",
    kpiGapsNone: "No gaps",
    kpiGapsSome: "What the scan could not read",
    details: "Details",
    sev: { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW", info: "INFO" },
    fixVerb_narrow: "Narrow",
    fixVerb_revoke: "Revoke",
    fixVerb_resolve: "Decide",
    decision: "Decision",
    decisionHint:
      "No permission changes: an unknown condition decides this path. Decide it (in darb.yaml, or as the step says), then rescan.",
    errorTitle: "The server answered with an error:",
    lastScan: "LAST SCAN · {when}",
    findingsSub: "{n} findings: {p} attack paths, {s} settings",
    subAll: "all confirmed",
    subSome: "{n} unconfirmed",
    compare: "Compare with earlier scan",
    exportReport: "Export report",
    chipAll: "All",
    chips: { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" },
    coverageOk: "Coverage complete",
    coverageOkNote: "No gaps.",
    coverageGaps: "{n} coverage gaps",
    coverageGap: "1 coverage gap",
    coverageGapsNote: "What the scan could not read: findings that depend on it may be missing.",
    truncatedNote: "Some path lists were shortened at their cap per pair; fixes stay exact.",
    showGaps: "Show the gaps",
    hideGaps: "Hide the gaps",
    searchFindings: "Search a resource or fingerprint…",
    sortLabel: "Sort",
    sortSevere: "Most severe first",
    sortRule: "By rule",
    fixLabel: "FIX",
    open: "Open",
    showing: "Showing {n} of {m}",
    showMore: "Show more",
    noFindings: "No findings match.",
    noFixShort: "No fix within the constraints",
    changesN: "{n} changes",
    back: "Findings",
    status_confirmed: "Confirmed",
    status_confirmed_unless_denied: "Confirmed unless denied",
    status_unconfirmed: "Unconfirmed",
    entryIs: "Entry: {entry}",
    alsoClosesOne: "1 other path closed by the same fix",
    alsoClosesN: "{n} other paths closed by the same fix",
    cheapestFix: "Cheapest fix",
    costIs: "cost {cost}",
    sides: { identity: "identity", resource: "resource", trust: "trust", credential: "credential", boundary: "boundary", rbac: "RBAC", workload: "workload", mapping: "mapping", node: "node", exposure: "exposure" },
    kindsFix: { narrow: "narrow", revoke: "revoke", resolve: "resolve" },
    breaks: "Breaks",
    requires: "Holds only together with:",
    pendingNote: "Decide the unknowns first, then rescan: only the known steps are verified.",
    engineSays: "darb's suggestion, as the engine writes it",
    alternative: "Alternative",
    altNone: "No other fix that shares no change with this one.",
    undecided: "What would decide it",
    evidence: "Evidence",
    location: "Where",
    explanation: "Explanation",
    aiGenerated: "AI-generated",
    templateText: "Template",
    notFound: "This finding is not in the loaded report.",
    postureFix: "A setting, not a path: change it where it is defined.",
    fixSetting: "Fix this setting",
    fixesSub: "{n} changes close {m} of {p} attack paths · cost {c}",
    decideFirst: "Decide first",
    decideFirstNote: "These change no permission: each decides an unknown condition. Decide them (in darb.yaml, or as the step says), then rescan: the changes below may become fewer.",
    changesTitle: "Changes",
    changesNote: "Each change once, with the paths whose cheapest fix includes it: those in the most paths first.",
    inFixOfOne: "In the fix of 1 path",
    inFixOfN: "In the fix of {n} paths",
    closesAlone: "Closes it alone",
    decides: "Decides",
    decidesIt: "Decides it",
    decidesHint: "If it is intended, the path disappears; otherwise it becomes confirmed and needs a change.",
    afterDecision: "After a decision",
    decidesSubOne: "1 decision decides {paths}",
    decidesSubTwo: "2 decisions decide {paths}",
    decidesSubN: "{d} decisions decide {paths}",
    alsoDecidesOne: "1 other path decided by the same decision",
    alsoDecidesN: "{n} other paths decided by the same decision",
    kpiChangesDecideOne: "Close {paths} · 1 decision to make",
    kpiChangesDecideTwo: "Close {paths} · 2 decisions to make",
    kpiChangesDecideN: "Close {paths} · {d} decisions to make",
    withOther: "With 1 more change",
    withOthers: "With {n} more changes",
    noFixNote: "darb found no change it may make that cuts these paths; each path's page says why.",
    noPathsFix: "No attack paths: nothing to fix.",
    pickerTitle: "New scan",
    pickerProfile: "AWS profile",
    pickerNone: "No AWS (Kubernetes only)",
    pickerRegions: "Regions",
    pickerNoRegions: "No region found. Add one: region in your AWS config file, AWS_REGION, or darb serve --aws-region R. Without one, the profile's own region is scanned.",
    pickerRegionsHint: "None ticked: the profile's own region.",
    pickerContexts: "Kubernetes contexts",
    pickerNoContexts: "No kubeconfig context found.",
    pickerReadOnly: "Read only. Credentials stay with the AWS SDK and kubectl's config; only names are sent.",
    pickerStart: "Start scan",
    pickerCancel: "Close",
    pickerEmpty: "Choose an AWS profile or a Kubernetes context.",
  },
  ar: {
    overview: "نظرة عامة",
    findings: "النتائج",
    fixes: "الإصلاحات",
    scans: "الفحوص",
    soon: "قريباً",
    run: "فحص جديد",
    dark: "داكن",
    light: "فاتح",
    themeLabel: "الثيم",
    language: "اللغة",
    local: "يعمل محلياً · لا شيء يغادر جهازك",
    sources: "المصادر المتصلة",
    noSource: "لا مصدر مباشر بعد: ابدأ فحصاً جديداً.",
    search: "ابحث…",
    alerts: "التنبيهات",
    alertsN: "التنبيهات: {n} حرجة",
    connecting: "جارٍ الاتصال…",
    liveScan: "الفحص المباشر",
    activity: "النشاط المباشر",
    logEmpty: "تظهر الأحداث هنا أثناء الفحص.",
    scanning: "يفحص",
    complete: "اكتمل الفحص · {n} مسار",
    viewPaused: "العرض متوقف مؤقتاً · الفحص مستمر",
    failed: "فشل الفحص",
    cancelled: "أُلغي الفحص",
    idle: "لا يوجد فحص مباشر بعد",
    idleHint: "اختر ملف AWS والمناطق وسياقات Kubernetes، وتابع الفحص هنا أثناء عمله.",
    idleHintOff: "الفحص المباشر غير متاح على هذا الخادم.",
    live: "مباشر",
    done: "تم",
    pausedTag: "متوقف",
    failedTag: "فشل",
    cancelledTag: "أُلغي",
    readyTag: "جاهز",
    pause: "إيقاف مؤقت",
    resume: "استئناف",
    cancel: "إلغاء",
    cancelling: "جارٍ الإلغاء…",
    scanningNow: "جارٍ الفحص…",
    svcDone: "تم",
    svcGaps: "تم · مع فجوات",
    calls: "{calls} طلب · {failed} فشل",
    phase_connect: "الاتصال",
    phase_collect: "جمع البيانات",
    phase_analyze: "البحث عن المسارات",
    phase_report: "كتابة التقرير",
    log_service_done: "{where}: تم",
    log_service_failed_calls: "{where}: تم، مع طلبات فاشلة (فجوات تغطية في التقرير)",
    log_call_failed: "{where}: فشل {api}",
    log_scan_cancelled: "أُلغي الفحص، ويبقى التقرير المحمّل قبله.",
    log_scan_failed: "فشل الفحص",
    log_logs_dropped: "لم يُحفظ {count} سطراً آخر (حُفظ أول {kept})",
    logPath: "مسار مكتشف: {path}",
    logComplete: "اكتمل الفحص · {n} مسار",
    statusRunning: "فحص مباشر يعمل · {sources}",
    statusPaused: "العرض متوقف مؤقتاً · الفحص مستمر",
    statusLoaded: "التقرير محمّل · {n} نتيجة",
    statusNone: "لا يوجد فحص محمّل",
    noReport: "لا يوجد فحص محمّل: شغّل فحصاً مباشراً، أو ابدأ darb serve --snapshot DIR.",
    openLink: "افتح الرابط الذي طبعه darb serve. كل رابط يعمل مرة واحدة: لرابط جديد اضغط Enter في الطرفية التي يعمل فيها darb serve.",
    map: "خريطة المسارات",
    mapHint: "اضغط على أي عقدة أو مسار لتتبّعه",
    legendVuln: "قابل للاستغلال",
    legendOk: "وصول مقصود",
    showTop: "كل المسارات الأخطر",
    noPaths: "لا مسارات هجوم في هذا الفحص.",
    top: "أخطر المسارات",
    fixThis: "أصلح هذا المسار",
    verified: "مُتحقَّق منه",
    cost: "التكلفة",
    closes: "يغلق",
    closesN: "{n} مساراً",
    closesFew: "{n} مسارات",
    closesTwo: "مسارين",
    closesOne: "مساراً واحداً",
    exportFix: "معاينة وتصدير الإصلاح",
    exportOff: "التصدير معطّل: شغّل darb serve مع ‎--out DIR (مجلد موجود لا يكتب فيه غيرك) لتصدير ملفات الإصلاح.",
    exportNoFix: "لا إصلاح لهذا المسار يمكن تصديره.",
    exportHint: "عاين ملفات الإصلاح، ثم اكتبها في مجلد جديد داخل {dir}. لا يشغّل darb شيئاً.",
    exportTitle: "معاينة وتصدير الإصلاح",
    exportNothingRuns: "يكتب darb ملفات فقط ولا يشغّل شيئاً: تقرؤها، ثم تشغّل aws.sh بنفسك.",
    exportLoading: "تُبنى الملفات…",
    exportClose: "إغلاق",
    exportWrite: "اكتب الملفات",
    exportSnapshot: "لقطة",
    exportLive: "فحص حي",
    exportCollected: "مبنية على بيانات جُمعت في {time}",
    exportCheckBefore: "تحقق أن الحالة الحالية تطابق before/ قبل التشغيل: كل خطوة تقرأ وثيقة الحساب وتتوقف إن اختلفت.",
    exportModelOnly: "تحقق منه نموذج darb فقط: الفحص الحي لا ملفات له تُرقَّع ويُعاد فحصها.",
    exportRevokes: "هذا الإصلاح يزيل صلاحية (إلغاء، أو حذف سياسة). تأكد أن لا شيء يحتاجها.",
    exportAckRevoke: "أؤكد أن هذا الإصلاح يزيل صلاحية، وأنها غير مطلوبة.",
    exportShowFiles: "اعرض الملفات",
    exportWithCommands: "خطوات لها أوامر في aws.sh ({n})",
    exportByHand: "خطوات يدوية في plan.md ({n})",
    exportTagCmd: "أمر",
    exportTagManual: "يدوي",
    exportNone: "لا شيء.",
    exportFiles: "الملفات ({n})، كاملة",
    exportLines: "الأسطر: {n}",
    exportAckData: "قرأت الملفات وأعرف أنها مبنية على بيانات {time}",
    exportAckModelOnly: "أعرف أن هذا الإصلاح تحقق منه نموذج darb فقط.",
    exportWhere: "تُكتب في مجلد جديد داخل {dir}، ولا يُستبدل أي شيء.",
    exportExpires: "يمكن كتابة هذه المعاينة مرة واحدة، حتى {time}.",
    exportExpired: "انتهت هذه المعاينة أو كُتبت من قبل.",
    exportAgain: "عاين من جديد",
    exportDone: "كُتبت الملفات. لم يشغّل darb شيئاً.",
    exportRunHint: "اقرأ plan.md، ثم شغّل aws.sh بنفسك عبر bash بالـ profile الذي يذكره. يشرح plan.md كيف تتراجع عن كل خطوة.",
    exportUnknownTime: "وقت غير معروف",
    safety: "لا يُكتب أي ملف قبل تأكيدك، ولا يشغّل darb شيئاً.",
    noFix: "لا إصلاح ضمن القيود: اطّلع على البدائل عبر darb explain.",
    fixNarrow: "ضيّق {policy}",
    fixRevoke: "ألغِ {policy}",
    fixResolve: "احسم: {resolve}",
    fixMore: "+{n} تغييرات أخرى",
    lanes: ["نقاط الدخول", "الهويات", "الوصول", "الأصول الحساسة"],
    kinds: { entry: "نقطة دخول", identity: "هوية", access: "وصول", jewel: "أصل حساس" },
    inPaths: "في {n} مسارات",
    inPath: "في مسار واحد",
    kpiPaths: "مسارات هجوم",
    kpiPathsAll: "كلها مؤكدة",
    kpiPathsSome: "{n} غير مؤكدة",
    kpiCrit: "حرجة",
    kpiCritSome: "تحتاج إصلاحاً اليوم",
    kpiCritNone: "لا شيء حرج",
    kpiChanges: "تغييرات تغلق المسارات",
    kpiChangesNote: "من {n} نتيجة",
    kpiGaps: "فجوات التغطية",
    kpiGapsNone: "لا فجوات",
    kpiGapsSome: "ما لم يستطع الفحص قراءته",
    details: "التفاصيل",
    sev: { critical: "حرج", high: "عالٍ", medium: "متوسط", low: "منخفض", info: "معلومة" },
    fixVerb_narrow: "ضيّق",
    fixVerb_revoke: "ألغِ",
    fixVerb_resolve: "احسم",
    decision: "قرار",
    decisionHint: "لا تغيير في الصلاحيات: شرط غير معروف يحسم هذا المسار. احسمه (في darb.yaml أو كما تقول الخطوة)، ثم أعد الفحص.",
    errorTitle: "ردّ الخادم بخطأ:",
    lastScan: "آخر فحص · {when}",
    findingsSub: "{n} نتيجة: {p} مسار هجوم و{s} إعداداً",
    subAll: "كلها مؤكدة",
    subSome: "{n} غير مؤكدة",
    compare: "قارن مع فحص سابق",
    exportReport: "تصدير التقرير",
    chipAll: "الكل",
    chips: { critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة", info: "معلومات" },
    coverageOk: "التغطية كاملة",
    coverageOkNote: "لا فجوات.",
    coverageGaps: "{n} فجوة تغطية",
    coverageGap: "فجوة تغطية واحدة",
    coverageGapsNote: "ما لم يستطع الفحص قراءته: قد تنقص نتائج تعتمد عليه.",
    truncatedNote: "بعض قوائم المسارات مختصرة عند حدّها لكل زوج، والإصلاحات دقيقة.",
    showGaps: "اعرض الفجوات",
    hideGaps: "أخفِ الفجوات",
    searchFindings: "ابحث باسم مورد أو بصمة…",
    sortLabel: "الترتيب",
    sortSevere: "الأخطر أولاً",
    sortRule: "حسب القاعدة",
    fixLabel: "الإصلاح",
    open: "افتح",
    showing: "يعرض {n} من {m}",
    showMore: "اعرض المزيد",
    noFindings: "لا نتائج مطابقة.",
    noFixShort: "لا إصلاح ضمن القيود",
    changesN: "{n} تغييرات",
    back: "النتائج",
    status_confirmed: "مؤكد",
    status_confirmed_unless_denied: "مؤكد ما لم يُمنع",
    status_unconfirmed: "غير مؤكد",
    entryIs: "نقطة الدخول: {entry}",
    alsoClosesOne: "مسار آخر يغلقه نفس الإصلاح",
    alsoClosesN: "{n} مسارات أخرى يغلقها نفس الإصلاح",
    cheapestFix: "أرخص إصلاح",
    costIs: "التكلفة {cost}",
    sides: { identity: "هوية", resource: "مورد", trust: "ثقة", credential: "اعتماد", boundary: "حدود الصلاحيات", rbac: "RBAC", workload: "حمل العمل", mapping: "الربط", node: "العقدة", exposure: "الانكشاف" },
    kindsFix: { narrow: "تضييق", revoke: "إلغاء", resolve: "حسم" },
    breaks: "يقطع",
    requires: "لا يصح إلا مع:",
    pendingNote: "احسم المجهولات أولاً ثم أعد الفحص: الخطوات المعروفة وحدها مُتحقَّق منها.",
    engineSays: "اقتراح darb كما يكتبه المحرك",
    alternative: "البديل",
    altNone: "لا إصلاح آخر لا يشارك هذا الإصلاح أي تغيير.",
    undecided: "ما يحسمه",
    evidence: "الأدلة",
    location: "الموقع",
    explanation: "الشرح",
    aiGenerated: "مولَّد بالذكاء الاصطناعي",
    templateText: "قالب",
    notFound: "هذه النتيجة ليست في التقرير المحمّل.",
    postureFix: "إعداد وليس مساراً: غيّره حيث يُعرَّف.",
    fixSetting: "أصلح هذا الإعداد",
    fixesSub: "{n} تغييرات تغلق {m} من {p} مسارات · التكلفة {c}",
    decideFirst: "احسم أولاً",
    decideFirstNote: "لا تغيّر هذه أي صلاحية: كل منها يحسم شرطاً غير معروف. احسمها (في darb.yaml أو كما تقول الخطوة) ثم أعد الفحص، فقد تقل التغييرات أدناه.",
    changesTitle: "التغييرات",
    changesNote: "كل تغيير مرة واحدة، مع المسارات التي يشمله أرخص إصلاح لها: الأكثر مسارات أولاً.",
    inFixOfOne: "ضمن إصلاح مسار واحد",
    inFixOfN: "ضمن إصلاح {n} مسارات",
    closesAlone: "يغلقه وحده",
    decides: "يحسم",
    decidesIt: "يحسمه",
    decidesHint: "إن كان مقصوداً يختفي المسار، وإلا يصبح مؤكداً ويحتاج تغييراً.",
    afterDecision: "بعد قرار",
    decidesSubOne: "قرار واحد يحسم {paths}",
    decidesSubTwo: "قراران يحسمان {paths}",
    decidesSubN: "{d} قرارات تحسم {paths}",
    alsoDecidesOne: "مسار آخر يحسمه نفس القرار",
    alsoDecidesN: "{n} مسارات أخرى يحسمها نفس القرار",
    kpiChangesDecideOne: "تغلق {paths} · قرار واحد للحسم",
    kpiChangesDecideTwo: "تغلق {paths} · قراران للحسم",
    kpiChangesDecideN: "تغلق {paths} · {d} قرارات للحسم",
    withOther: "مع تغيير آخر",
    withOthers: "مع {n} تغييرات أخرى",
    noFixNote: "لم تجد darb تغييراً مسموحاً يقطع هذه المسارات، وصفحة كل مسار تبيّن السبب.",
    noPathsFix: "لا مسارات هجوم: لا شيء لإصلاحه.",
    pickerTitle: "فحص جديد",
    pickerProfile: "ملف AWS",
    pickerNone: "بدون AWS (Kubernetes فقط)",
    pickerRegions: "المناطق",
    pickerNoRegions: "لا توجد منطقة. أضف واحدة: region في ملف إعدادات AWS، أو AWS_REGION، أو darb serve --aws-region R. بدونها تُفحص منطقة الملف نفسه.",
    pickerRegionsHint: "بلا اختيار: منطقة الملف نفسه.",
    pickerContexts: "سياقات Kubernetes",
    pickerNoContexts: "لا يوجد سياق في kubeconfig.",
    pickerReadOnly: "قراءة فقط. تبقى بيانات الاعتماد مع AWS SDK وإعدادات kubectl، ولا تُرسل إلا الأسماء.",
    pickerStart: "ابدأ الفحص",
    pickerCancel: "إغلاق",
    pickerEmpty: "اختر ملف AWS أو سياق Kubernetes.",
  },
};

// The rules' titles, by rule ID (darb rules list). The report gives the
// English one: a rule this page does not know shows it.
const RULES = {
  "DARB-PATH-001": ["A workload can read crown-jewel data", "حمل عمل يستطيع قراءة بيانات حساسة"],
  "DARB-PATH-002": ["Privilege escalation leads to crown-jewel data", "تصعيد صلاحيات يصل إلى بيانات حساسة"],
  "DARB-PATH-003": ["Crown-jewel data is publicly readable", "بيانات حساسة يقرؤها أي أحد"],
  "DARB-POST-001": ["IRSA trust policy accepts any service account", "سياسة ثقة IRSA تقبل أي حساب خدمة"],
  "DARB-POST-002": ["Node group allows IMDSv1", "مجموعة العقد تسمح بـ IMDSv1"],
  "DARB-POST-003": ["Container runs privileged", "حاوية تعمل بامتيازات كاملة (privileged)"],
  "DARB-POST-004": [
    "Service account token mounted in a workload whose account has RBAC permissions",
    "رمز حساب الخدمة مركَّب في حمل عمل لحسابه صلاحيات RBAC",
  ],
  "DARB-POST-005": ["Crown-jewel bucket has Block Public Access off", "حظر الوصول العام معطّل على bucket حساس"],
  "DARB-POST-006": ["KMS key rotation is off", "تدوير مفتاح KMS معطّل"],
  "DARB-POST-007": [
    "Namespace has no default-deny ingress NetworkPolicy",
    "مساحة أسماء بلا NetworkPolicy تمنع الوارد افتراضياً",
  ],
  "DARB-POST-008": [
    "Sensitive action granted on every resource or to every principal",
    "إجراء حساس ممنوح على كل الموارد أو لكل الجهات",
  ],
  "DARB-POST-009": ["Root user has active access keys", "للمستخدم الجذر مفاتيح وصول فعّالة"],
  "DARB-POST-010": ["Account S3 Block Public Access is off", "حظر الوصول العام في S3 معطّل على مستوى الحساب"],
};

// ruleTitle: rule id's title in the current language; fallback (the
// report's title) for a rule this page does not know.
export function ruleTitle(id, fallback) {
  const r = RULES[id];
  return r ? r[lang === "ar" ? 1 : 0] : fallback || id;
}

const LANG = "darb-lang";
const THEME = "darb-theme";

let lang = pick(localStorage.getItem(LANG), ["en", "ar"], "en");
let theme = pick(localStorage.getItem(THEME), ["dark", "light"], "dark");
const listeners = [];

function pick(v, allowed, dflt) {
  return allowed.includes(v) ? v : dflt;
}

// t is the text of key in the current language, {name} replaced by vars.
export function t(key, vars = {}) {
  const s = STRINGS[lang][key] ?? STRINGS.en[key] ?? key;
  if (typeof s !== "string") {
    return s;
  }
  return s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
}

// tx is t as parts: the text around each {name}, and the value itself in
// its place, so a value may be an element (a name kept left to right).
export function tx(key, vars = {}) {
  const s = STRINGS[lang][key] ?? STRINGS.en[key] ?? key;
  const out = [];
  let at = 0;
  for (const m of String(s).matchAll(/\{(\w+)\}/g)) {
    out.push(s.slice(at, m.index));
    out.push(m[1] in vars ? vars[m[1]] : m[0]);
    at = m.index + m[0].length;
  }
  out.push(s.slice(at));
  return out.filter((x) => x !== "");
}

export function currentLang() {
  return lang;
}

// The numbers of the page are written in Latin digits in both languages, as
// the design does (and as darb's other outputs do).
export function num(n) {
  return Number(n).toLocaleString("en");
}

// onChange registers a function to run after the language or theme changes.
export function onChange(fn) {
  listeners.push(fn);
}

export function setLang(v) {
  lang = pick(v, ["en", "ar"], "en");
  localStorage.setItem(LANG, lang);
  apply();
}

export function setTheme(v) {
  theme = pick(v, ["dark", "light"], "dark");
  localStorage.setItem(THEME, theme);
  apply();
}

// apply sets the page's language, direction and theme, translates every
// static text ([data-t], [data-t-ph], [data-t-aria], [data-t-title]), and
// tells the listeners.
export function apply() {
  const root = document.documentElement;
  root.lang = lang;
  root.dir = lang === "ar" ? "rtl" : "ltr";
  root.dataset.theme = theme;
  for (const n of document.querySelectorAll("[data-t]")) {
    n.textContent = t(n.dataset.t);
  }
  for (const n of document.querySelectorAll("[data-t-ph]")) {
    n.setAttribute("placeholder", t(n.dataset.tPh));
  }
  for (const n of document.querySelectorAll("[data-t-aria]")) {
    n.setAttribute("aria-label", t(n.dataset.tAria));
  }
  for (const n of document.querySelectorAll("[data-t-title]")) {
    n.setAttribute("title", t(n.dataset.tTitle));
  }
  document.getElementById("lang-en").setAttribute("aria-pressed", String(lang === "en"));
  document.getElementById("lang-ar").setAttribute("aria-pressed", String(lang === "ar"));
  document.getElementById("theme-dark").setAttribute("aria-pressed", String(theme === "dark"));
  document.getElementById("theme-light").setAttribute("aria-pressed", String(theme === "light"));
  for (const fn of listeners) {
    fn();
  }
}

// reducedMotion: the user asked for less motion.
export function reducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}
