// An attack path's "Where is the problem" card (DARB-PATH-001, the simple
// view): where the attacker starts and what data they reach, then each
// step of the path: what it allows and where that is written (a policy's
// statement and its lines, a Kubernetes file and line, or the AWS Console
// page and read-only commands). The step the fix cuts is marked, with the
// change (the engine's own remediation, fetched as the fix panel's preview
// is) and what it may break. Everything shown is the report's
// (finding.where) or the engine's: the page invents no line and no value.

import { get } from "./api.js";
import { el, ltr } from "./dom.js";
import { extend, t, tx } from "./i18n.js";
import { shortName } from "./pathmap.js";
import { code, command, copyable, fileLine } from "./where.js";

extend({
  en: {
    pwTitle: "Where is the problem",
    pwStartExposed: "The attacker starts at the workload {entry}, which is exposed through {via}.",
    pwStartCompromised: "The attacker starts at the workload {entry}, if it is taken over (darb assumes any pod may be).",
    pwStartLeak: "The attacker starts with a leaked access key of {entry}.",
    pwStartAnon: "The attacker starts with no identity at all: an anonymous request.",
    pwStartOther: "The attacker starts at {entry}.",
    pwReachPII: "From there they reach personal data in {jewel}.",
    pwReachSecret: "From there they reach the secret {jewel}.",
    pwReachData: "From there they reach sensitive data in {jewel}.",
    pwStep: "Step {n}",
    pwCutChip: "The fix cuts this step",
    pw_RUNS_AS: "The workload {from} runs as the service account {to}.",
    pw_ASSUMES: "{from} can take on the role {to}.",
    pw_CAN_READ: "{from} can read {to}.",
    pw_CAN_DECRYPT: "{from} can decrypt with the key {to}.",
    pw_PROTECTS: "The key {from} encrypts the data of {to}: reading it needs a decrypt with this key.",
    pw_other: "{from} → {to} ({kind}).",
    pw_CAN_ESCALATE: "{from} can become {to}: {how}.",
    pw_CAN_READ_PLAINTEXT: "{from} can read {to} in plaintext.",
    pw_CAN_READ_PLAINTEXT_mount: "{from} is given {to}: its pod spec names it (no RBAC read needed).",
    "pw_CAN_READ_PLAINTEXT_pod-create": "{from} can read {to}: it may create a pod that names it.",
    pw_HOLDS_KEY: "The leaked access key is {to}'s.",
    pw_NODE_ROLE: "{from} can take the node's role {to} through the instance metadata.",
    pw_MAPS_TO: "{from} is mapped to {to}.",
    pwHow: "by {sub}",
    "pwHow_iam:passrole": "by passing a role to a new service resource (iam:PassRole)",
    pwHow_rbac: "through its Kubernetes RBAC permissions",
    "pwHow_rbac-bind": "by binding a role to itself (RBAC bind)",
    "pwHow_rbac-escalate": "by rewriting the role it is bound to (RBAC escalate)",
    "pwHow_rewrite-resource-policy": "by rewriting the resource's policy",
    "pwHow_iam:modify-policy": "by changing a policy of it",
    "pwHow_iam:boundary": "by removing its permissions boundary",
    "pwHow_iam:set-default-version": "by switching a managed policy's default version",
    "pwHow_iam:add-to-group": "by adding a user to a group",
    "pwHow_iam:create-access-key": "by creating an access key for it",
    "pwHow_iam:login-profile": "by setting its console password",
    "pwHow_sa-token": "by reading the service account's token",
    pwActions: "Grants: {list}",
    pwWrittenAt: "Written in",
    pwK8sAt: "Defined in",
    pwEntry: "Entry point",
    pwEntryVia: "{obj} exposes the workload outside the cluster ({via}).",
    pwAfter: "After",
    pwAddTf: "Add this to {policy}, in {file} at line {line}:",
    pwAddPolicy: "Add this statement to the policy {policy}:",
    pwFullDiff: "Show the whole change (diff)",
    pwFullPolicy: "Show the whole policy after the change",
    pwStatement: "{policy} · statement {n} of {of}",
    pwDefault: "AWS's default key policy: written in none of your files (darb assumed it).",
    pwNoPlace: "darb does not know a file or line for this step.",
    pwProtectsTf: "From the encryption settings of {to}; darb does not name their line.",
    pwConsole: "In the AWS Console",
    pwRead: "Read it (read only)",
    pwShowJSON: "Show the statement",
    pwMarked: "The highlighted line grants {list}.",
    pwChange: "What to change",
    pwChange_narrow: "Narrow the grant in {policy}: {from} stops having {list} on {to}.",
    pwChange_revoke: "Remove the grant in {policy}: {from} loses {list} on {to}.",
    pwChange_other: "The fix changes this step: {policy}.",
    pwLoading: "Computing the change…",
    pwNoAfter: "The engine has no verified patch for this step; see the fix below.",
    pwVerified: "darb applied the change in memory and the path is cut.",
    pwVerifiedFiles: "darb applied the change to a copy of the files, scanned them again, and the path is cut.",
    pwBreaksTitle: "What may break",
    pwBreaksDecrypt: "{users} can no longer decrypt the data of {jewel} with the key {key}; the rest of {list} stays as it is.",
    pwBreaksNarrow: "{users} lose {list} on {to}; the rest stays as it is.",
    pwBreaksRevoke: "{users} lose {list} on {to}, and may lose what the same statement grants elsewhere.",
    pwBreaksTrust: "{users} can no longer take on the role {to}.",
    pwBreaksNobody: "darb sees no one in the inputs who uses {from}.",
    pwIntended: "If they need this data, the access is intended: declare it in darb.yaml (intended_access) instead of applying this fix.",
    pwW_workload: "the workload {name}",
    pwW_sa: "the service account {name}",
    pwW_role: "the role {name}",
    pwW_user: "the user {name}",
    pwW_other: "{name}",
    pwAnd: " and ",
  },
  ar: {
    pwTitle: "أين المشكلة",
    pwStartExposed: "يبدأ المهاجم من الحمل {entry} المكشوف عبر {via}.",
    pwStartCompromised: "يبدأ المهاجم من الحمل {entry} إن اختُرق (يفترض darb أن أي pod قد يُخترق).",
    pwStartLeak: "يبدأ المهاجم بمفتاح وصول مسرّب لـ {entry}.",
    pwStartAnon: "يبدأ المهاجم دون أي هوية: طلب مجهول.",
    pwStartOther: "يبدأ المهاجم من {entry}.",
    pwReachPII: "ومن هناك يصل إلى بيانات شخصية في {jewel}.",
    pwReachSecret: "ومن هناك يصل إلى السر {jewel}.",
    pwReachData: "ومن هناك يصل إلى بيانات حساسة في {jewel}.",
    pwStep: "الخطوة {n}",
    pwCutChip: "يقطعها الإصلاح",
    pw_RUNS_AS: "الحمل {from} يعمل بحساب الخدمة {to}.",
    pw_ASSUMES: "{from} يستطيع تولّي الدور {to}.",
    pw_CAN_READ: "{from} يستطيع قراءة {to}.",
    pw_CAN_DECRYPT: "{from} يستطيع فك التشفير بالمفتاح {to}.",
    pw_PROTECTS: "المفتاح {from} يشفّر بيانات {to}، فقراءتها تحتاج فك تشفير بهذا المفتاح.",
    pw_other: "{from} إلى {to} ({kind}).",
    pw_CAN_ESCALATE: "{from} يستطيع أن يصبح {to}: {how}.",
    pw_CAN_READ_PLAINTEXT: "{from} يستطيع قراءة {to} نصاً واضحاً.",
    pw_CAN_READ_PLAINTEXT_mount: "{from} يُعطى {to} لأن مواصفات الـ pod تذكره (دون حاجة لصلاحية قراءة RBAC).",
    "pw_CAN_READ_PLAINTEXT_pod-create": "{from} يستطيع قراءة {to} لأنه يستطيع إنشاء pod يذكره.",
    pw_HOLDS_KEY: "مفتاح الوصول المسرّب يخص {to}.",
    pw_NODE_ROLE: "{from} يستطيع أخذ دور العقدة {to} عبر بيانات المثيل الوصفية.",
    pw_MAPS_TO: "{from} مربوط بـ {to}.",
    pwHow: "عبر {sub}",
    "pwHow_iam:passrole": "بتمرير دور إلى مورد خدمة جديد (iam:PassRole)",
    pwHow_rbac: "عبر صلاحياته في Kubernetes RBAC",
    "pwHow_rbac-bind": "بربط دور بنفسه (RBAC bind)",
    "pwHow_rbac-escalate": "بتعديل الدور المربوط به (RBAC escalate)",
    "pwHow_rewrite-resource-policy": "بإعادة كتابة سياسة المورد",
    "pwHow_iam:modify-policy": "بتعديل إحدى سياساته",
    "pwHow_iam:boundary": "بإزالة حدود صلاحياته (permissions boundary)",
    "pwHow_iam:set-default-version": "بتبديل النسخة الافتراضية لسياسة مُدارة",
    "pwHow_iam:add-to-group": "بإضافة مستخدم إلى مجموعة",
    "pwHow_iam:create-access-key": "بإنشاء مفتاح وصول له",
    "pwHow_iam:login-profile": "بتعيين كلمة مرور الدخول إلى Console له",
    "pwHow_sa-token": "بقراءة رمز حساب الخدمة",
    pwActions: "تمنح: {list}",
    pwWrittenAt: "مكتوبة في",
    pwK8sAt: "مُعرَّف في",
    pwEntry: "نقطة الدخول",
    pwEntryVia: "{obj} يكشف الحمل خارج العنقود ({via}).",
    pwAfter: "بعد",
    pwAddTf: "أضف هذا إلى {policy}، في {file} عند السطر {line}:",
    pwAddPolicy: "أضف هذه الجملة إلى السياسة {policy}:",
    pwFullDiff: "اعرض التعديل كاملاً (diff)",
    pwFullPolicy: "اعرض السياسة كاملة بعد التعديل",
    pwStatement: "{policy} · الجملة {n} من {of}",
    pwDefault: "سياسة المفتاح الافتراضية من AWS: غير مكتوبة في أي من ملفاتك (افترضها darb).",
    pwNoPlace: "لا يعرف darb ملفاً أو سطراً لهذه الخطوة.",
    pwProtectsTf: "من إعدادات تشفير {to}، ولا يحدد darb سطرها.",
    pwConsole: "في AWS Console",
    pwRead: "اقرأها (قراءة فقط)",
    pwShowJSON: "اعرض الجملة",
    pwMarked: "السطر المظلل يمنح {list}.",
    pwChange: "المطلوب تغييره",
    pwChange_narrow: "ضيّق المنح في {policy}: يتوقف {from} عن {list} على {to}.",
    pwChange_revoke: "ألغِ المنح في {policy}: يفقد {from} ‏{list} على {to}.",
    pwChange_other: "يغيّر الإصلاح هذه الخطوة: {policy}.",
    pwLoading: "يحسب darb التغيير…",
    pwNoAfter: "لا يملك المحرك تعديلاً مُتحققاً منه لهذه الخطوة؛ انظر الإصلاح أدناه.",
    pwVerified: "طبّق darb التغيير في الذاكرة فانقطع المسار.",
    pwVerifiedFiles: "طبّق darb التغيير على نسخة من الملفات وأعاد فحصها، فانقطع المسار.",
    pwBreaksTitle: "ما قد يتعطل",
    pwBreaksDecrypt: "لن يستطيع {users} فك تشفير بيانات {jewel} بالمفتاح {key}، ويبقى باقي {list} كما هو.",
    pwBreaksNarrow: "يفقد {users} ‏{list} على {to}، ويبقى الباقي كما هو.",
    pwBreaksRevoke: "يفقد {users} ‏{list} على {to}، وقد يفقدون ما تمنحه الجملة نفسها لغيره.",
    pwBreaksTrust: "لن يستطيع {users} تولّي الدور {to}.",
    pwBreaksNobody: "لا يرى darb في المدخلات من يستخدم {from}.",
    pwIntended: "إن كانوا يحتاجون هذه البيانات فعلاً، فالوصول مقصود: صرّح به في darb.yaml ‏(intended_access) بدل تطبيق هذا الإصلاح.",
    pwW_workload: "الحمل {name}",
    pwW_sa: "حساب الخدمة {name}",
    pwW_role: "الدور {name}",
    pwW_user: "المستخدم {name}",
    pwW_other: "{name}",
    pwAnd: " و",
  },
});

// pathCard: the card of path finding f, or null when the report has no
// steps for it.
export function pathCard(f) {
  const w = f.where;
  if (!w || !(w.steps || []).length) {
    return null;
  }
  const steps = w.steps;
  const card = el(
    "section",
    { cls: "panel where-card where-path" },
    el("div", { cls: "panel-head" }, el("h2", { cls: "section-title", text: t("pwTitle") })),
    el("p", { cls: "where-summary" }, ...start(w.start, f.entry), " ", ...reach(f, steps.length)),
  );
  const entry = exposures(w.exposures || []);
  if (entry) {
    card.append(entry);
  }
  const list = el("ol", { cls: "where-steps" });
  steps.forEach((s, i) => list.append(step(f, s, i, steps)));
  card.append(list);
  return card;
}

// exposures: the entry point: each object that exposes the first workload
// (its kind and name), where it is defined or the command that reads it.
function exposures(list) {
  if (!list.length) {
    return null;
  }
  const box = el("div", { cls: "where-entry" }, el("h3", { cls: "fact-title", text: t("pwEntry") }));
  for (const x of list) {
    const l = x.location || {};
    box.append(el("p", { cls: "where-step-text" }, ...tx("pwEntryVia", { obj: ltr(l.address || x.via, "mono"), via: ltr(x.via, "mono") })));
    if (l.file) {
      box.append(el("p", { cls: "where-place" }, el("span", { cls: "where-label", text: t("pwK8sAt") }), fileLine({ ...l, address: "" })));
    }
    if ((x.read_commands || []).length) {
      box.append(commands(x.read_commands));
    }
  }
  return box;
}

// start: where the attacker starts, from the entry's reason.
function start(reason, entry) {
  const name = ltr(shortName(entry), "mono");
  const r = String(reason || "");
  if (r.startsWith("exposed:")) {
    return tx("pwStartExposed", { entry: name, via: ltr(r.slice("exposed:".length), "mono") });
  }
  if (r === "assume-compromised") {
    return tx("pwStartCompromised", { entry: name });
  }
  if (r === "credential-leak") {
    return tx("pwStartLeak", { entry: name });
  }
  if (r === "anonymous" || r === "internet") {
    return tx("pwStartAnon", {});
  }
  return tx("pwStartOther", { entry: name });
}

// reach: the data reached, by the jewel's class and kind.
function reach(f, n) {
  const cls = String(f.jewel_classification || "").toLowerCase();
  const jewel = ltr(shortName(f.jewel), "mono");
  if (cls.includes("pii") || cls.includes("personal")) {
    return tx("pwReachPII", { jewel, n });
  }
  if (/secret/.test(String(f.jewel)) || cls === "secret") {
    return tx("pwReachSecret", { jewel, n });
  }
  return tx("pwReachData", { jewel, n });
}

// how: how an escalation goes, in words (its sub as the engine names it
// when there are none for it).
function how(sub) {
  const k = "pwHow_" + (sub.startsWith("iam:passrole:") ? "iam:passrole" : sub);
  return hasKey(k) ? t(k) : el("span", {}, ...tx("pwHow", { sub: ltr(sub, "mono") }));
}

// step: one step, what it allows, where it is written, and, when the fix
// cuts it, the change and what it may break.
function step(f, s, i, steps) {
  const base = "pw_" + String(s.kind).replace(/\[.*$/, "");
  const sub = (/\[(.*)\]$/.exec(String(s.kind)) || [])[1] || "";
  const key = hasKey(base + "_" + sub) ? base + "_" + sub : base;
  const vars = { from: ltr(shortName(s.from), "mono"), to: ltr(shortName(s.to), "mono"), kind: ltr(s.kind, "mono"), how: how(sub) };
  const text = el("p", { cls: "where-step-text" }, ...tx(hasKey(key) ? key : "pw_other", vars));
  const head = el(
    "div",
    { cls: "where-step-head" },
    el("span", { cls: "where-step-n", text: t("pwStep", { n: i + 1 }) }),
    s.cut ? el("span", { cls: "where-cut-chip", text: t("pwCutChip") }) : null,
  );
  const li = el("li", { cls: "where-step" + (s.cut ? " cut" : "") }, head, text);
  if ((s.actions || []).length) {
    li.append(el("p", { cls: "aside-text" }, ...tx("pwActions", { list: ltr(s.actions.join(", "), "mono") })));
  }
  li.append(...places(s));
  // The statements the fix changes are open; the others fold.
  const changed = new Set((s.cut && s.cut.statements) || []);
  (s.statements || []).forEach((st, j) => li.append(statement(st, s, changed.has(j))));
  if (s.cut) {
    li.append(cutBlock(f, s, steps[i + 1]));
  }
  return li;
}

function hasKey(key) {
  return t(key) !== key;
}

// places: where a step of facts is written (a Kubernetes file and line,
// or the read command), or that darb does not know.
function places(s) {
  const out = [];
  if (s.location && s.location.file) {
    // The engine knows where the object starts, not the line of its field.
    out.push(el("p", { cls: "where-place" }, el("span", { cls: "where-label", text: t("pwK8sAt") }), fileLine(s.location)));
  }
  if ((s.read_commands || []).length) {
    out.push(commands(s.read_commands));
  }
  if (!out.length && !(s.statements || []).length) {
    const msg = s.kind === "PROTECTS" ? tx("pwProtectsTf", { to: ltr(shortName(s.to), "mono") }) : [t("pwNoPlace")];
    out.push(el("p", { cls: "aside-text" }, ...msg));
  }
  return out;
}

// statement: a statement's policy, number and Sid, where it is written,
// and its JSON with the granting lines marked (open on the cut step,
// folded on the others).
function statement(st, s, open) {
  const head = el(
    "div",
    { cls: "where-stmt-head" },
    el("h3", { cls: "fact-title" }, ...tx("pwStatement", { policy: ltr(policyName(st.policy), "mono"), n: st.index + 1, of: st.of })),
    st.sid ? ltr("Sid: " + st.sid, "mono") : null,
  );
  const box = el("div", { cls: "where-stmt" }, head);
  if (st.default) {
    box.append(el("p", { cls: "aside-text", text: t("pwDefault") }));
  } else if (st.location && st.location.file) {
    box.append(el("p", { cls: "where-place" }, el("span", { cls: "where-label", text: t("pwWrittenAt") }), fileLine(st.location)));
  }
  if ((st.console || []).length) {
    box.append(el("p", { cls: "where-place" }, el("span", { cls: "where-label", text: t("pwConsole") }), ltr(st.console.join(" › "), "mono")));
  }
  if ((st.read_commands || []).length) {
    box.append(commands(st.read_commands));
  }
  const json = [copyable(code(st.json, st.highlight, "del"), st.json)];
  if ((st.highlight || []).length && (s.actions || []).length) {
    json.push(el("p", { cls: "aside-text" }, ...tx("pwMarked", { list: ltr(s.actions.join(", "), "mono") })));
  }
  if (open) {
    box.append(...json);
  } else {
    box.append(el("details", { cls: "where-json" }, el("summary", { text: t("pwShowJSON") }), ...json));
  }
  return box;
}

// commands: read-only commands, one per line, left to right.
function commands(cmds) {
  return el(
    "div",
    { cls: "where-place" },
    el("span", { cls: "where-label", text: t("pwRead") }),
    ...cmds.map(command),
  );
}

// policyName: a policy ID as a reader names it: a Terraform address as
// written, an account policy by its role or resource and its name.
function policyName(id) {
  const s = String(id || "");
  if (!s.startsWith("arn:")) {
    return s;
  }
  const [base, part] = s.split("#");
  const name = shortName(base);
  return part ? name + " · " + part : name;
}

// cutBlock: the change the fix makes to the step, after it as the engine
// patches it, and what it may break.
function cutBlock(f, s, next) {
  const c = s.cut || {};
  // An element sits in one place: each sentence gets its own list.
  const list = () => ltr((c.actions || s.actions || []).join(", "), "mono");
  const vars = { policy: ltr(policyName(c.policy), "mono"), from: ltr(shortName(s.from), "mono"), to: ltr(shortName(s.to), "mono"), list: list() };
  const kind = c.fix_kind === "narrow" || c.fix_kind === "revoke" ? c.fix_kind : "other";
  const after = el("div", { cls: "where-after" }, el("p", { cls: "hint", text: t("pwLoading") }));
  const box = el(
    "div",
    { cls: "where-cut" },
    el("h3", { cls: "fact-title", text: t("pwChange") }),
    el("p", {}, ...tx("pwChange_" + kind, vars)),
    after,
    el("div", { cls: "where-warn" }, el("h3", { cls: "fact-title", text: t("pwBreaksTitle") }), el("p", {}, ...breaks(f, s, c, next, list())), el("p", { cls: "aside-text", text: t("pwIntended") })),
  );
  fillAfter(after, f.fingerprint, c.policy);
  return box;
}

// breaks: who loses what, from the cut's own facts.
function breaks(f, s, c, next, list) {
  const from = ltr(shortName(s.from), "mono");
  const to = ltr(shortName(s.to), "mono");
  if (!(c.users || []).length) {
    return tx("pwBreaksNobody", { from });
  }
  const users = el("span", {}, ...joined(c.users.map(who)));
  if (c.side === "trust") {
    return tx("pwBreaksTrust", { users, to });
  }
  if (c.fix_kind === "narrow" && s.kind.startsWith("CAN_DECRYPT") && next && next.kind === "PROTECTS") {
    return tx("pwBreaksDecrypt", { users, jewel: ltr(shortName(next.to), "mono"), key: to, list });
  }
  return tx(c.fix_kind === "revoke" ? "pwBreaksRevoke" : "pwBreaksNarrow", { users, to, list });
}

// who: an identity as words: its kind and its name.
function who(id) {
  const s = String(id);
  const name = ltr(shortName(s), "mono");
  let k = "other";
  if (/^k8s:.*\/ServiceAccount\//.test(s)) {
    k = "sa";
  } else if (s.startsWith("k8s:")) {
    k = "workload";
  } else if (/:role\//.test(s)) {
    k = "role";
  } else if (/:user\//.test(s)) {
    k = "user";
  }
  return el("span", {}, ...tx("pwW_" + k, { name }));
}

function joined(parts) {
  const out = [];
  parts.forEach((p, i) => {
    if (i) {
      out.push(i === parts.length - 1 ? t("pwAnd") : "، ");
    }
    out.push(p);
  });
  return out;
}

// fillAfter: the engine's verified patch of the finding, as the fix
// panel's preview gets it: only what to add (the lines added to a file,
// with the file and the line they go at, or the statement added to a
// policy), each copyable with its full values; the whole diff or policy
// folded below.
async function fillAfter(box, fp, policy) {
  let rem;
  try {
    rem = (await get("/api/v1/fixes/" + encodeURIComponent(fp) + "/remediation")).remediation;
  } catch {
    rem = null;
  }
  const fix = ((rem && rem.fixes) || []).find((x) => x.verified_in_memory && (x.diff || (x.policies || []).length));
  if (!fix) {
    box.replaceChildren(el("p", { cls: "aside-text", text: t("pwNoAfter") }));
    return;
  }
  const kids = [el("h3", { cls: "fact-title", text: t("pwAfter") })];
  if (fix.diff) {
    const runs = addedRuns(fix.diff);
    for (const r of runs) {
      kids.push(
        el("p", { cls: "aside-text" }, ...tx("pwAddTf", { policy: ltr(policyName(policy), "mono"), file: ltr(r.file, "mono"), line: r.line })),
        copyable(wrapped(code(r.text, r.text.split("\n").map((_, i) => i + 1), "add")), r.text),
      );
    }
    const whole = copyable(wrapped(code(fix.diff.replace(/\n$/, ""), plusLines(fix.diff), "add")), fix.diff);
    kids.push(runs.length ? el("details", { cls: "where-json" }, el("summary", { text: t("pwFullDiff") }), whole) : whole);
  } else {
    const pol = fix.policies.find((x) => x.id === policy) || fix.policies[0];
    const stmt = addedStatement(pol.document);
    if (stmt) {
      kids.push(el("p", { cls: "aside-text" }, ...tx("pwAddPolicy", { policy: ltr(policyName(pol.id), "mono") })), copyable(code(stmt, stmt.split("\n").map((_, i) => i + 1), "add"), stmt));
    }
    const whole = copyable(code(pol.document, [], "add"), pol.document);
    kids.push(stmt ? el("details", { cls: "where-json" }, el("summary", { text: t("pwFullPolicy") }), whole) : whole);
  }
  kids.push(el("p", { cls: "verified where-verified", text: t(fix.verified_on_patched_files ? "pwVerifiedFiles" : "pwVerified") }));
  box.replaceChildren(...kids);
}

// wrapped: a code block whose long lines wrap (a patched line is long,
// and its end is the change).
function wrapped(pre) {
  pre.classList.add("wrap");
  return pre;
}

// plusLines: the added lines of a unified diff (from 1).
function plusLines(diff) {
  return String(diff)
    .replace(/\n$/, "")
    .split("\n")
    .map((l, i) => (l.startsWith("+") && !l.startsWith("+++") ? i + 1 : 0))
    .filter(Boolean);
}

// addedRuns: each run of added lines of a unified diff, without its "+",
// with its file (from "+++ b/…") and the line of the new file it starts at
// (from its hunk's header and the lines before it).
function addedRuns(diff) {
  const out = [];
  let file = "";
  let line = 0;
  let run = null;
  for (const l of String(diff).replace(/\n$/, "").split("\n")) {
    const h = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(l);
    if (l.startsWith("+++ ")) {
      file = l.slice(4).replace(/^b\//, "");
    } else if (h) {
      line = Number(h[1]);
      run = null;
    } else if (l.startsWith("+")) {
      if (!run) {
        run = { file, line, lines: [] };
        out.push(run);
      }
      run.lines.push(l.slice(1));
      line++;
    } else if (!l.startsWith("-") && !l.startsWith("---")) {
      run = null;
      line++;
    } else {
      run = null;
    }
  }
  return out.map((r) => ({ file: r.file, line: r.line, text: dedent(r.lines).join("\n") }));
}

// addedStatement: the statement the engine added to a policy (its Sid
// starts with "DarbCut"), from its opening brace to its closing, dedented;
// "" when there is none.
function addedStatement(doc) {
  const lines = String(doc).split("\n");
  const at = lines.findIndex((l) => /"Sid":\s*"DarbCut/.test(l));
  if (at < 0) {
    return "";
  }
  const indent = (l) => l.length - l.trimStart().length;
  const inner = indent(lines[at]);
  let a = at;
  while (a > 0 && !(lines[a].trim() === "{" && indent(lines[a]) < inner)) {
    a--;
  }
  let b = at;
  while (b < lines.length - 1 && !(/^\s*},?$/.test(lines[b]) && indent(lines[b]) < inner)) {
    b++;
  }
  const block = lines.slice(a, b + 1);
  block[block.length - 1] = block[block.length - 1].replace(/,\s*$/, "");
  return dedent(block).join("\n");
}

// dedent: lines without the indent they all share.
function dedent(lines) {
  const n = Math.min(...lines.filter((l) => l.trim()).map((l) => l.length - l.trimStart().length));
  return lines.map((l) => l.slice(Number.isFinite(n) ? n : 0));
}
