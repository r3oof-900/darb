// The page's two languages and two themes. The choice is kept in
// localStorage (this origin only); Arabic sets dir="rtl" on the whole page.

import { ltr } from "./dom.js";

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
    alertsN: { one: "Alerts: 1 critical", other: "Alerts: {n} critical" },
    connecting: "Connecting…",
    liveScan: "Live scan",
    activity: "Live activity",
    logEmpty: "Events appear here while a scan runs.",
    scanning: "Scanning",
    complete: { one: "Scan complete · 1 path", other: "Scan complete · {n} paths" },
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
    svcCancelled: "Cancelled",
    calls: { one: "1 call · {failed} failed", other: "{n} calls · {failed} failed" },
    phase_connect: "Connecting",
    phase_collect: "Collecting",
    phase_analyze: "Finding paths",
    phase_report: "Writing the report",
    log_service_done: "{where}: done",
    log_service_failed_calls: "{where}: done, with failed calls (coverage gaps in the report)",
    log_service_stopped: "{where}: stopped before its end (coverage gaps in the report)",
    log_call_failed: "{where}: {api} failed",
    log_scan_cancelled: "The scan was cancelled; the report loaded before stays.",
    log_scan_failed: "The scan failed",
    log_logs_dropped: { one: "1 more log line was not kept (the first {kept} are)", other: "{n} more log lines were not kept (the first {kept} are)" },
    logPath: "Path found: {path}",
    logComplete: { one: "Scan complete · 1 path", other: "Scan complete · {n} paths" },
    statusRunning: "Live scan running · {sources}",
    statusPaused: "View paused · the scan goes on",
    statusLoaded: { one: "Report loaded · 1 finding", other: "Report loaded · {n} findings" },
    statusNone: "No scan loaded",
    noReport: "No scan loaded: run a live scan, or start darb serve --snapshot DIR.",
    linkGone: "This link has ended: restart {cmd} or press Enter in its terminal for a new link.",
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
    closesPaths: { one: "1 path", other: "{n} paths" },
    exportFix: "Preview & export fix",
    exportOff: "Exports are off: start darb serve with --out DIR (an existing directory only you can write to) to export a fix's files.",
    exportNoFix: "This path has no fix to export.",
    exportHint: "Preview the fix's files, then write them into a new folder of {dir}. darb runs nothing.",
    exportTitle: "Preview & export fix",
    exportNothingRuns: "darb writes files only. It runs nothing: you read them, then run {script} yourself.",
    exportNothingRunsManual: "darb writes files only. It runs nothing: you read {plan}, then do its steps by hand.",
    exportLoading: "Building the files…",
    exportClose: "Close",
    exportWrite: "Write the files",
    exportSrc_snapshot: "SNAPSHOT",
    exportSrc_live_scan: "LIVE SCAN",
    exportCollected: "Built on data collected {time}",
    exportCheckBefore: "Check that the current state matches {before} before running: each step reads the account's document and stops if it differs.",
    exportCheckManual: "Check that the account still matches this data before changing anything by hand.",
    exportModelOnly: "Verified in darb's model only: a live scan has no files to patch and rescan.",
    exportRevokes: "This fix removes a grant (a revoke, or a policy deleted). Confirm that nothing needs it.",
    exportAckRevoke: "I confirm this fix removes a grant, and that the grant is not needed.",
    exportShowFiles: "Show the files",
    exportWithCommands: "Steps with commands in {script} ({n})",
    exportByHand: "Steps by hand in {plan} ({n})",
    exportTagCmd: "COMMAND",
    exportTagManual: "BY HAND",
    exportNone: "None.",
    exportFiles: "The files ({n}), whole",
    exportLines: { one: "1 line", other: "{n} lines" },
    exportAckData: "I read the files and know they are built on data from {time}",
    exportAckModelOnly: "I know this fix is verified in darb's model only.",
    exportWhere: "They go into a new folder of {dir}; nothing is overwritten.",
    exportExpires: "This preview can be written once, until {time}.",
    exportExpired: "This preview expired or was already written.",
    exportAgain: "Preview again",
    exportDone: "Written. darb ran nothing.",
    exportRunHint: "Read {plan}, then run {script} with bash yourself, with the profile it names. {plan} says how to undo each step.",
    exportRunHintManual: "Read {plan}, then do its steps by hand.",
    exportUnknownTime: "an unknown time",
    exportSrcDir: "Directory {dir}",
    exportSrcProfile: "AWS profile {name}",
    exportSrcRegions: "regions {list}",
    exportSrcContexts: "Kubernetes contexts {list}",
    exportSrcSep: "; ",
    exportNote_collected_from_mtime: "The snapshot records no collection time: this is when its manifest.json was last modified.",
    exportNote_live_scan_started: "When this live scan started: what it read, it read after.",
    exportNote_collected_unknown: "When the data was collected is unknown.",
    exportStep_replace_inline_policy: "Replace the inline policy {policy} of {kind} {principal} (account {account})",
    exportStep_delete_inline_policy: "Delete the inline policy {policy} of {kind} {principal} (account {account})",
    exportStep_todo: "As darb states it, in English:",
    exportWhy_not_verified_in_model: "No command written: darb did not verify this fix in its model.",
    exportWhy_not_verified_on_snapshot: "No command written: darb did not verify this fix on the patched snapshot.",
    exportWhy_steps_not_written: "No command written: the fix holds steps darb could not write.",
    exportKind_role: "role",
    exportKind_user: "user",
    exportKind_group: "group",
    safety: "No file is written until you confirm. darb runs nothing.",
    noFix: "No fix within the constraints: see the alternatives with darb explain.",
    fixNarrow: "Narrow {policy}",
    fixRevoke: "Revoke {policy}",
    fixResolve: "Decide: {resolve}",
    fixMore: { one: "+1 more change", other: "+{n} more changes" },
    lanes: ["ENTRY POINTS", "IDENTITIES", "ACCESS", "CROWN JEWELS"],
    kinds: { entry: "Entry point", identity: "Identity", access: "Access", jewel: "Crown jewel" },
    inPaths: { one: "on 1 path", other: "on {n} paths" },
    kpiPaths: "Attack paths",
    kpiPathsAll: "All confirmed",
    kpiPathsSome: { one: "1 unconfirmed", other: "{n} unconfirmed" },
    kpiCrit: "Critical",
    kpiCritSome: "Fix today",
    kpiCritNone: "None critical",
    kpiChanges: "Changes that close paths",
    kpiChangesNote: { one: "Out of 1 finding", other: "Out of {n} findings" },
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
    findingsSub: "{findings}: {paths}, {settings}",
    subAll: "all confirmed",
    subSome: { one: "1 unconfirmed", other: "{n} unconfirmed" },
    compare: "Compare with earlier scan",
    exportReport: "Export report",
    chipAll: "All",
    chips: { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" },
    coverageOk: "Coverage complete",
    coverageOkNote: "No gaps.",
    coverageGaps: { one: "1 coverage gap", other: "{n} coverage gaps" },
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
    changesN: { one: "1 change", other: "{n} changes" },
    back: "Findings",
    status_confirmed: "Confirmed",
    status_confirmed_unless_denied: "Confirmed unless denied",
    status_unconfirmed: "Unconfirmed",
    entryIs: "Entry: {entry}",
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
    fixesSub: { one: "1 change closes {m} of {p} attack paths · cost {c}", other: "{n} changes close {m} of {p} attack paths · cost {c}" },
    decideFirst: "Decide first",
    decideFirstNote: "These change no permission: each decides an unknown condition. Decide them (in darb.yaml, or as the step says), then rescan: the changes below may become fewer.",
    changesTitle: "Changes",
    changesNote: "Each change once, with the paths whose cheapest fix includes it: those in the most paths first.",
    closesAlone: "Closes it alone",
    decides: "Decides",
    decidesIt: "Decides it",
    decidesHint: "If it is intended, the path disappears; otherwise it becomes confirmed and needs a change.",
    afterDecision: "After a decision",
    withOthers: { one: "With 1 more change", other: "With {n} more changes" },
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
    findingsN: { one: "1 finding", other: "{n} findings" },
    attackPathsN: { one: "1 attack path", other: "{n} attack paths" },
    settingsN: { one: "1 setting", other: "{n} settings" },
    alsoCloses: { one: "1 other path closed by the same fix", other: "{n} other paths closed by the same fix" },
    alsoDecides: { one: "1 other path decided by the same decision", other: "{n} other paths decided by the same decision" },
    inFixOf: { one: "In the fix of 1 path", other: "In the fix of {n} paths" },
    decidesSub: { one: "1 decision decides {paths}", other: "{n} decisions decide {paths}" },
    kpiChangesDecide: { one: "Close {paths} · 1 decision to make", other: "Close {paths} · {n} decisions to make" },
    settings: "Settings",
    aiSection: "AI explanation",
    aiIntro: "Optional. When you ask, darb sends a finding's evidence to the model you choose, after showing it to you. The model only explains: it decides nothing, and darb never reads what it writes.",
    provider: "Provider",
    "provider_anthropic": "Anthropic (Claude)",
    "provider_openai-compatible": "OpenAI-compatible (any server, or a model on this machine)",
    apiURL: "API URL",
    apiURLHint: "The base address of the API, over HTTPS. Plain HTTP only for a model on this machine (127.0.0.1, localhost or ::1).",
    model: "Model",
    modelDefault: "Default: {model}",
    apiKey: "API key",
    keyPlaceholder: "Paste the key",
    keySaved: "Key ending in {last4}",
    keySavedShort: "Key saved",
    keyFromEnv: "From environment variable {name}",
    keyNone: "No key yet",
    keyNotNeeded: "No key needed: the model is on this machine",
    keyMemory: "The key is kept in darb serve's memory only: never written to disk, never sent back to this page. It is gone when darb serve stops.",
    keyForgotOnChange: "The key was for another provider or host, so it was forgotten. Enter the key for this one.",
    forgetKey: "Forget the key",
    redactIDs: "Replace identifiers with tokens",
    redactHint: "Account IDs, ARNs and names are sent as tokens such as arn-0001 and put back here.",
    save: "Save",
    saved: "Saved",
    testConn: "Test connection",
    testing: "Testing…",
    testOK: "Connected · {model}",
    testFail: "The connection test failed:",
    testHint: "Test connection sends a fixed request with no data from your report.",
    destNone: "Set the API URL to see where requests go.",
    destLocal: "Requests go to {host}, on this machine: they do not leave it.",
    destRemote: "Requests go to {host}, outside this machine.",
    explainAI: "Explain with AI",
    aiSummary: "AI summary",
    aiSummarySub: "An executive summary of the findings, written by the model you set up",
    openSettings: "Open Settings",
    sendTitle: "Send to the model?",
    sendTo: "Destination",
    sendLocal: "{host} · on this machine: it does not leave it",
    sendRemote: "{host} · leaves this machine",
    sendWhatTokens: "This is exactly what is sent: secrets redacted, identifiers replaced with tokens.",
    sendWhatPlain: "This is exactly what is sent: secrets redacted, identifiers as they are.",
    consent: "I agree to send this to {host}",
    consentGiven: "You agreed to send to {host} in this session.",
    send: "Send",
    sending: "Waiting for the model…",
    aiLabel: "AI-generated explanation · {model}",
    aiFailed: "The AI explanation failed",
    aiAttack: "The attack",
    aiFix: "The fix",
    aiDisclaimer: "Written by a model from darb's evidence. darb's own results are unchanged.",
    llmCode_llm_off: "The AI explanation is not available on this server.",
    llmCode_llm_not_ready: "Set up the AI explanation in Settings first: a provider, a model, and a key unless the model is on this machine.",
    llmCode_llm_bad_settings: "These settings cannot be used.",
    llmCode_llm_bad_key: "This key cannot be used.",
    llmCode_llm_consent_required: "Tick your agreement to send this first.",
    llmCode_llm_settings_changed: "The provider or host changed since this was shown. Open it again.",
    llmCode_llm_no_preview: "This request expired or was sent already. Open it again.",
    llmCode_llm_no_finding: "This finding is not in the loaded report.",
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
    alertsN: { zero: "التنبيهات: لا تنبيهات حرجة", one: "التنبيهات: تنبيه حرج واحد", two: "التنبيهات: تنبيهان حرجان", few: "التنبيهات: {n} تنبيهات حرجة", many: "التنبيهات: {n} تنبيهاً حرجاً", other: "التنبيهات: {n} تنبيه حرج" },
    connecting: "جارٍ الاتصال…",
    liveScan: "الفحص المباشر",
    activity: "النشاط المباشر",
    logEmpty: "تظهر الأحداث هنا أثناء الفحص.",
    scanning: "يفحص",
    complete: { zero: "اكتمل الفحص · لا مسارات", one: "اكتمل الفحص · مسار واحد", two: "اكتمل الفحص · مساران", few: "اكتمل الفحص · {n} مسارات", many: "اكتمل الفحص · {n} مساراً", other: "اكتمل الفحص · {n} مسار" },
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
    svcCancelled: "أُلغي",
    calls: { zero: "لا طلبات · {failed} فشل", one: "طلب واحد · {failed} فشل", two: "طلبان · {failed} فشل", few: "{n} طلبات · {failed} فشل", many: "{n} طلباً · {failed} فشل", other: "{n} طلب · {failed} فشل" },
    phase_connect: "الاتصال",
    phase_collect: "جمع البيانات",
    phase_analyze: "البحث عن المسارات",
    phase_report: "كتابة التقرير",
    log_service_done: "{where}: تم",
    log_service_failed_calls: "{where}: تم، مع طلبات فاشلة (فجوات تغطية في التقرير)",
    log_service_stopped: "{where}: توقّف قبل نهايته (فجوات تغطية في التقرير)",
    log_call_failed: "{where}: فشل {api}",
    log_scan_cancelled: "أُلغي الفحص، ويبقى التقرير المحمّل قبله.",
    log_scan_failed: "فشل الفحص",
    log_logs_dropped: { zero: "لم يُحفظ أي سطر آخر (حُفظ أول {kept})", one: "لم يُحفظ سطر آخر (حُفظ أول {kept})", two: "لم يُحفظ سطران آخران (حُفظ أول {kept})", few: "لم تُحفظ {n} أسطر أخرى (حُفظ أول {kept})", many: "لم يُحفظ {n} سطراً آخر (حُفظ أول {kept})", other: "لم يُحفظ {n} سطر آخر (حُفظ أول {kept})" },
    logPath: "مسار مكتشف: {path}",
    logComplete: { zero: "اكتمل الفحص · لا مسارات", one: "اكتمل الفحص · مسار واحد", two: "اكتمل الفحص · مساران", few: "اكتمل الفحص · {n} مسارات", many: "اكتمل الفحص · {n} مساراً", other: "اكتمل الفحص · {n} مسار" },
    statusRunning: "فحص مباشر يعمل · {sources}",
    statusPaused: "العرض متوقف مؤقتاً · الفحص مستمر",
    statusLoaded: { zero: "التقرير محمّل · لا نتائج", one: "التقرير محمّل · نتيجة واحدة", two: "التقرير محمّل · نتيجتان", few: "التقرير محمّل · {n} نتائج", many: "التقرير محمّل · {n} نتيجةً", other: "التقرير محمّل · {n} نتيجة" },
    statusNone: "لا يوجد فحص محمّل",
    noReport: "لا يوجد فحص محمّل: شغّل فحصاً مباشراً، أو ابدأ darb serve --snapshot DIR.",
    linkGone: "انتهى هذا الرابط: أعد تشغيل {cmd} أو اضغط Enter في الطرفية لرابط جديد.",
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
    closesPaths: { zero: "{n} مسار", one: "مساراً واحداً", two: "مسارين", few: "{n} مسارات", many: "{n} مساراً", other: "{n} مسار" },
    exportFix: "معاينة وتصدير الإصلاح",
    exportOff: "التصدير معطّل: شغّل darb serve مع ‎--out DIR (مجلد موجود لا يكتب فيه غيرك) لتصدير ملفات الإصلاح.",
    exportNoFix: "لا إصلاح لهذا المسار يمكن تصديره.",
    exportHint: "عاين ملفات الإصلاح، ثم اكتبها في مجلد جديد داخل {dir}. لا يشغّل darb شيئاً.",
    exportTitle: "معاينة وتصدير الإصلاح",
    exportNothingRuns: "يكتب darb ملفات فقط ولا يشغّل شيئاً: تقرؤها، ثم تشغّل {script} بنفسك.",
    exportNothingRunsManual: "يكتب darb ملفات فقط ولا يشغّل شيئاً: تقرأ {plan}، ثم تنفّذ خطواته يدوياً.",
    exportLoading: "تُبنى الملفات…",
    exportClose: "إغلاق",
    exportWrite: "اكتب الملفات",
    exportSrc_snapshot: "لقطة",
    exportSrc_live_scan: "فحص حي",
    exportCollected: "مبنية على بيانات جُمعت في {time}",
    exportCheckBefore: "تحقق أن الحالة الحالية تطابق {before} قبل التشغيل: كل خطوة تقرأ وثيقة الحساب وتتوقف إن اختلفت.",
    exportCheckManual: "تحقق أن الحساب ما زال يطابق هذه البيانات قبل أي تغيير يدوي.",
    exportModelOnly: "تحقق منه نموذج darb فقط: الفحص الحي لا ملفات له تُرقَّع ويُعاد فحصها.",
    exportRevokes: "هذا الإصلاح يزيل صلاحية (إلغاء، أو حذف سياسة). تأكد أن لا شيء يحتاجها.",
    exportAckRevoke: "أؤكد أن هذا الإصلاح يزيل صلاحية، وأنها غير مطلوبة.",
    exportShowFiles: "اعرض الملفات",
    exportWithCommands: "خطوات لها أوامر في {script} ({n})",
    exportByHand: "خطوات يدوية في {plan} ({n})",
    exportTagCmd: "أمر",
    exportTagManual: "يدوي",
    exportNone: "لا شيء.",
    exportFiles: "الملفات ({n})، كاملة",
    exportLines: { zero: "لا أسطر", one: "سطر واحد", two: "سطران", few: "{n} أسطر", many: "{n} سطراً", other: "{n} سطر" },
    exportAckData: "قرأت الملفات وأعرف أنها مبنية على بيانات {time}",
    exportAckModelOnly: "أعرف أن هذا الإصلاح تحقق منه نموذج darb فقط.",
    exportWhere: "تُكتب في مجلد جديد داخل {dir}، ولا يُستبدل أي شيء.",
    exportExpires: "يمكن كتابة هذه المعاينة مرة واحدة، حتى {time}.",
    exportExpired: "انتهت هذه المعاينة أو كُتبت من قبل.",
    exportAgain: "عاين من جديد",
    exportDone: "كُتبت الملفات. لم يشغّل darb شيئاً.",
    exportRunHint: "اقرأ {plan}، ثم شغّل {script} بنفسك عبر bash بالـ profile الذي يذكره. يشرح {plan} كيف تتراجع عن كل خطوة.",
    exportRunHintManual: "اقرأ {plan}، ثم نفّذ خطواته يدوياً.",
    exportUnknownTime: "وقت غير معروف",
    exportSrcDir: "المجلد {dir}",
    exportSrcProfile: "ملف AWS ‏{name}",
    exportSrcRegions: "المناطق {list}",
    exportSrcContexts: "سياقات Kubernetes ‏{list}",
    exportSrcSep: "؛ ",
    exportNote_collected_from_mtime: "لا تسجّل اللقطة وقت جمعها: هذا وقت آخر تعديل لملف manifest.json فيها.",
    exportNote_live_scan_started: "وقت بدء هذا الفحص الحي: كل ما قرأه، قرأه بعد ذلك.",
    exportNote_collected_unknown: "وقت جمع البيانات غير معروف.",
    exportStep_replace_inline_policy: "استبدال السياسة المضمّنة {policy} في {kind} {principal} (الحساب {account})",
    exportStep_delete_inline_policy: "حذف السياسة المضمّنة {policy} من {kind} {principal} (الحساب {account})",
    exportStep_todo: "كما يذكرها darb، بالإنجليزية:",
    exportWhy_not_verified_in_model: "لم يُكتب أمر: لم يتحقق darb من هذا الإصلاح في نموذجه.",
    exportWhy_not_verified_on_snapshot: "لم يُكتب أمر: لم يتحقق darb من هذا الإصلاح على الـ snapshot بعد ترقيعه.",
    exportWhy_steps_not_written: "لم يُكتب أمر: في الإصلاح خطوات لم يستطع darb كتابتها.",
    exportKind_role: "الدور",
    exportKind_user: "المستخدم",
    exportKind_group: "المجموعة",
    safety: "لا يُكتب أي ملف قبل تأكيدك، ولا يشغّل darb شيئاً.",
    noFix: "لا إصلاح ضمن القيود: اطّلع على البدائل عبر darb explain.",
    fixNarrow: "ضيّق {policy}",
    fixRevoke: "ألغِ {policy}",
    fixResolve: "احسم: {resolve}",
    fixMore: { zero: "+لا تغييرات أخرى", one: "+تغيير آخر", two: "+تغييران آخران", few: "+{n} تغييرات أخرى", many: "+{n} تغييراً آخر", other: "+{n} تغيير آخر" },
    lanes: ["نقاط الدخول", "الهويات", "الوصول", "الأصول الحساسة"],
    kinds: { entry: "نقطة دخول", identity: "هوية", access: "وصول", jewel: "أصل حساس" },
    inPaths: { zero: "في {n} مسار", one: "في مسار واحد", two: "في مسارين", few: "في {n} مسارات", many: "في {n} مساراً", other: "في {n} مسار" },
    kpiPaths: "مسارات هجوم",
    kpiPathsAll: "كلها مؤكدة",
    kpiPathsSome: { zero: "لا نتائج غير مؤكدة", one: "نتيجة واحدة غير مؤكدة", two: "نتيجتان غير مؤكدتين", few: "{n} نتائج غير مؤكدة", many: "{n} نتيجةً غير مؤكدة", other: "{n} نتيجة غير مؤكدة" },
    kpiCrit: "حرجة",
    kpiCritSome: "تحتاج إصلاحاً اليوم",
    kpiCritNone: "لا شيء حرج",
    kpiChanges: "تغييرات تغلق المسارات",
    kpiChangesNote: { zero: "من {n} نتيجة", one: "من نتيجة واحدة", two: "من نتيجتين", few: "من {n} نتائج", many: "من {n} نتيجةً", other: "من {n} نتيجة" },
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
    findingsSub: "{findings}: {paths} و{settings}",
    subAll: "كلها مؤكدة",
    subSome: { zero: "لا نتائج غير مؤكدة", one: "نتيجة واحدة غير مؤكدة", two: "نتيجتان غير مؤكدتين", few: "{n} نتائج غير مؤكدة", many: "{n} نتيجةً غير مؤكدة", other: "{n} نتيجة غير مؤكدة" },
    compare: "قارن مع فحص سابق",
    exportReport: "تصدير التقرير",
    chipAll: "الكل",
    chips: { critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة", info: "معلومات" },
    coverageOk: "التغطية كاملة",
    coverageOkNote: "لا فجوات.",
    coverageGaps: { zero: "لا فجوات تغطية", one: "فجوة تغطية واحدة", two: "فجوتا تغطية", few: "{n} فجوات تغطية", many: "{n} فجوة تغطية", other: "{n} فجوة تغطية" },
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
    changesN: { zero: "لا تغييرات", one: "تغيير واحد", two: "تغييران", few: "{n} تغييرات", many: "{n} تغييراً", other: "{n} تغيير" },
    back: "النتائج",
    status_confirmed: "مؤكد",
    status_confirmed_unless_denied: "مؤكد ما لم يُمنع",
    status_unconfirmed: "غير مؤكد",
    entryIs: "نقطة الدخول: {entry}",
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
    fixesSub: { zero: "لا تغييرات · المسارات المغلقة {m} من {p} · التكلفة {c}", one: "تغيير واحد · المسارات المغلقة {m} من {p} · التكلفة {c}", two: "تغييران · المسارات المغلقة {m} من {p} · التكلفة {c}", few: "{n} تغييرات · المسارات المغلقة {m} من {p} · التكلفة {c}", many: "{n} تغييراً · المسارات المغلقة {m} من {p} · التكلفة {c}", other: "{n} تغيير · المسارات المغلقة {m} من {p} · التكلفة {c}" },
    decideFirst: "احسم أولاً",
    decideFirstNote: "لا تغيّر هذه أي صلاحية: كل منها يحسم شرطاً غير معروف. احسمها (في darb.yaml أو كما تقول الخطوة) ثم أعد الفحص، فقد تقل التغييرات أدناه.",
    changesTitle: "التغييرات",
    changesNote: "كل تغيير مرة واحدة، مع المسارات التي يشمله أرخص إصلاح لها: الأكثر مسارات أولاً.",
    closesAlone: "يغلقه وحده",
    decides: "يحسم",
    decidesIt: "يحسمه",
    decidesHint: "إن كان مقصوداً يختفي المسار، وإلا يصبح مؤكداً ويحتاج تغييراً.",
    afterDecision: "بعد قرار",
    withOthers: { zero: "مع لا تغييرات أخرى", one: "مع تغيير آخر", two: "مع تغييرين آخرين", few: "مع {n} تغييرات أخرى", many: "مع {n} تغييراً آخر", other: "مع {n} تغيير آخر" },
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
    findingsN: { zero: "لا نتائج", one: "نتيجة واحدة", two: "نتيجتان", few: "{n} نتائج", many: "{n} نتيجةً", other: "{n} نتيجة" },
    attackPathsN: { zero: "لا مسارات هجوم", one: "مسار هجوم واحد", two: "مسارا هجوم", few: "{n} مسارات هجوم", many: "{n} مسار هجوم", other: "{n} مسار هجوم" },
    settingsN: { zero: "لا إعدادات", one: "إعداد واحد", two: "إعدادان", few: "{n} إعدادات", many: "{n} إعداداً", other: "{n} إعداد" },
    alsoCloses: { zero: "لا مسارات أخرى يغلقها نفس الإصلاح", one: "مسار آخر يغلقه نفس الإصلاح", two: "مساران آخران يغلقهما نفس الإصلاح", few: "{n} مسارات أخرى يغلقها نفس الإصلاح", many: "{n} مساراً آخر يغلقه نفس الإصلاح", other: "{n} مسار آخر يغلقه نفس الإصلاح" },
    alsoDecides: { zero: "لا مسارات أخرى يحسمها نفس القرار", one: "مسار آخر يحسمه نفس القرار", two: "مساران آخران يحسمهما نفس القرار", few: "{n} مسارات أخرى يحسمها نفس القرار", many: "{n} مساراً آخر يحسمه نفس القرار", other: "{n} مسار آخر يحسمه نفس القرار" },
    inFixOf: { zero: "ضمن إصلاح {n} مسار", one: "ضمن إصلاح مسار واحد", two: "ضمن إصلاح مسارين", few: "ضمن إصلاح {n} مسارات", many: "ضمن إصلاح {n} مساراً", other: "ضمن إصلاح {n} مسار" },
    decidesSub: { zero: "لا قرارات تحسم {paths}", one: "قرار واحد يحسم {paths}", two: "قراران يحسمان {paths}", few: "{n} قرارات تحسم {paths}", many: "{n} قراراً يحسم {paths}", other: "{n} قرار يحسم {paths}" },
    kpiChangesDecide: { zero: "تغلق {paths} · لا قرارات للحسم", one: "تغلق {paths} · قرار واحد للحسم", two: "تغلق {paths} · قراران للحسم", few: "تغلق {paths} · {n} قرارات للحسم", many: "تغلق {paths} · {n} قراراً للحسم", other: "تغلق {paths} · {n} قرار للحسم" },
    settings: "الإعدادات",
    aiSection: "الشرح بالذكاء الاصطناعي",
    aiIntro: "اختياري. حين تطلب ذلك، يرسل darb أدلة النتيجة إلى النموذج الذي تختاره، بعد أن يعرضها عليك. النموذج يشرح فقط: لا يقرر شيئاً، وdarb لا يقرأ ما يكتبه.",
    provider: "المزوّد",
    "provider_anthropic": "Anthropic (Claude)",
    "provider_openai-compatible": "متوافق مع OpenAI (أي خادم، أو نموذج على هذا الجهاز)",
    apiURL: "عنوان الواجهة البرمجية (API)",
    apiURLHint: "العنوان الأساسي للواجهة البرمجية عبر HTTPS. ولا يُقبل HTTP العادي إلا لنموذج على هذا الجهاز (127.0.0.1 أو localhost أو ‎::1‎).",
    model: "النموذج",
    modelDefault: "الافتراضي: {model}",
    apiKey: "مفتاح الواجهة البرمجية",
    keyPlaceholder: "الصق المفتاح",
    keySaved: "مفتاح ينتهي بـ {last4}",
    keySavedShort: "المفتاح محفوظ",
    keyFromEnv: "من متغيّر البيئة {name}",
    keyNone: "لا مفتاح بعد",
    keyNotNeeded: "لا حاجة إلى مفتاح: النموذج على هذا الجهاز",
    keyMemory: "يُحفظ المفتاح في ذاكرة darb serve فقط: لا يُكتب على القرص ولا يُعاد إلى هذه الصفحة، ويزول عند إيقاف darb serve.",
    keyForgotOnChange: "كان المفتاح لمزوّد أو مضيف آخر، فنُسي. أدخل مفتاح هذا المزوّد.",
    forgetKey: "انسَ المفتاح",
    redactIDs: "استبدال المعرّفات برموز",
    redactHint: "تُرسَل أرقام الحسابات وARNs والأسماء رموزاً مثل arn-0001، ثم تُعاد إلى أصلها هنا.",
    save: "حفظ",
    saved: "تم الحفظ",
    testConn: "اختبار الاتصال",
    testing: "جارٍ الاختبار…",
    testOK: "تم الاتصال · {model}",
    testFail: "فشل اختبار الاتصال:",
    testHint: "يرسل اختبار الاتصال طلباً ثابتاً لا يحوي أي بيانات من تقريرك.",
    destNone: "اضبط عنوان الواجهة البرمجية لترى وجهة الطلبات.",
    destLocal: "تذهب الطلبات إلى {host} على هذا الجهاز: لا تغادره.",
    destRemote: "تذهب الطلبات إلى {host} خارج هذا الجهاز.",
    explainAI: "اشرح بالذكاء الاصطناعي",
    aiSummary: "ملخص بالذكاء الاصطناعي",
    aiSummarySub: "ملخص تنفيذي للنتائج يكتبه النموذج الذي ضبطته",
    openSettings: "افتح الإعدادات",
    sendTitle: "الإرسال إلى النموذج؟",
    sendTo: "الوجهة",
    sendLocal: "{host} · على هذا الجهاز: لا يغادره",
    sendRemote: "{host} · يغادر هذا الجهاز",
    sendWhatTokens: "هذا بالضبط ما سيُرسَل: الأسرار محجوبة، والمعرّفات مستبدلة برموز.",
    sendWhatPlain: "هذا بالضبط ما سيُرسَل: الأسرار محجوبة، والمعرّفات كما هي.",
    consent: "أوافق على إرسال هذا إلى {host}",
    consentGiven: "وافقت على الإرسال إلى {host} في هذه الجلسة.",
    send: "إرسال",
    sending: "بانتظار النموذج…",
    aiLabel: "شرح مولَّد بالذكاء الاصطناعي · {model}",
    aiFailed: "فشل الشرح بالذكاء الاصطناعي",
    aiAttack: "الهجوم",
    aiFix: "الإصلاح",
    aiDisclaimer: "كتبه نموذج من أدلة darb. نتائج darb نفسها لم تتغيّر.",
    llmCode_llm_off: "الشرح بالذكاء الاصطناعي غير متاح على هذا الخادم.",
    llmCode_llm_not_ready: "اضبط الشرح بالذكاء الاصطناعي في الإعدادات أولاً: مزوّد ونموذج، ومفتاح إلا إذا كان النموذج على هذا الجهاز.",
    llmCode_llm_bad_settings: "لا يمكن استخدام هذه الإعدادات.",
    llmCode_llm_bad_key: "لا يمكن استخدام هذا المفتاح.",
    llmCode_llm_consent_required: "علّم موافقتك على الإرسال أولاً.",
    llmCode_llm_settings_changed: "تغيّر المزوّد أو المضيف منذ عرض الطلب. افتحه من جديد.",
    llmCode_llm_no_preview: "انتهت صلاحية هذا الطلب أو أُرسل من قبل. افتحه من جديد.",
    llmCode_llm_no_finding: "هذه النتيجة ليست في التقرير المحمَّل.",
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
// The plural categories of Intl.PluralRules: a text with a count has a
// form for each category of its language (Arabic: zero, one, two, few,
// many, other; English: one, other), and its count is vars.n.
const CATEGORIES = ["zero", "one", "two", "few", "many", "other"];
const rules = {};

function isPlural(s) {
  return s !== null && typeof s === "object" && "other" in s && Object.keys(s).every((k) => CATEGORIES.includes(k));
}

// form: key's text in the page's language; for a text with a count, the
// form of vars.n's plural category.
function form(key, vars) {
  const s = STRINGS[lang][key] ?? STRINGS.en[key] ?? key;
  if (!isPlural(s)) {
    return s;
  }
  rules[lang] ??= new Intl.PluralRules(lang);
  return s[rules[lang].select(Number(vars.n))] ?? s.other;
}

// t: key's text with each {name} replaced; a number is written by num.
export function t(key, vars = {}) {
  const s = form(key, vars);
  if (typeof s !== "string") {
    return s;
  }
  return s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(typeof vars[k] === "number" ? num(vars[k]) : vars[k]) : m));
}

// tx is t as parts: the text around each {name}, and the value itself in
// its place, so a value may be an element (a name kept left to right). A
// number is an isolated left-to-right element too, so that the brackets
// and names around it keep their order in Arabic. An element used twice
// is copied.
export function tx(key, vars = {}) {
  const s = String(form(key, vars));
  const out = [];
  const used = new Set();
  let at = 0;
  for (const m of s.matchAll(/\{(\w+)\}/g)) {
    out.push(s.slice(at, m.index));
    let v = m[1] in vars ? vars[m[1]] : m[0];
    if (typeof v === "number") {
      v = ltr(num(v));
    } else if (v instanceof Node) {
      v = used.has(v) ? v.cloneNode(true) : v;
      used.add(v);
    }
    out.push(v);
    at = m.index + m[0].length;
  }
  out.push(s.slice(at));
  return out.filter((x) => x !== "");
}

// extend adds a module's strings (each language's keys) to the page's.
export function extend(more) {
  for (const l of Object.keys(more)) {
    Object.assign(STRINGS[l], more[l]);
  }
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
