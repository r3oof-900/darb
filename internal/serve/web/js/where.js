// A finding's "Where is the problem" card (the simple view): the resource
// and its policy's kind, the statement that causes it as JSON with the
// causing lines marked, where it is written (a file and its lines, or the
// AWS Console page and a read-only command), what darb-probe is, and the
// change after it (the statement above is how it is now), with what it may
// break. Everything shown is
// the report's (finding.where): the page invents no line and no value.

import { el, ltr } from "./dom.js";
import { extend, t, tx } from "./i18n.js";

extend({
  en: {
    whereTitle: "Where is the problem",
    whereCopy: "Copy",
    whereCopied: "Copied with the full values, account IDs included (the page masks them). Paste it only into your terminal or editor, never anywhere public.",
    whereCopyFail: "The browser refused the clipboard: nothing was copied.",
    whereResource: "Resource",
    wherePolicyKind: "Policy type",
    whereKind_trust: "Trust policy: who may take on this role",
    whereKind_identity: "Identity policy: what this identity may do",
    whereKind_resource: "Resource policy: who may use this resource",
    whereKind_rbac: "Kubernetes RBAC: what this account may do in the cluster",
    whereFile: "In the files",
    whereLines: "lines {a}–{b}",
    whereLine: "line {a}",
    whereOf: "the resource",
    whereConsole: "In the AWS Console",
    whereRead: "Read it (read only)",
    whereStatement: "Statement {n} of {of}",
    whereNoSid: "no Sid",
    whereCause: "The highlighted line lets any service account take on the role.",
    whereCurrent: "Current",
    whereSumAny: "Any service account, in any namespace of the cluster, can take on the role {role}: the trust policy accepts the pattern {pattern} instead of one service account's name.",
    whereSumNs: "Any service account in the namespace {ns} can take on the role {role}: the trust policy accepts the pattern {pattern} instead of one service account's name.",
    whereSumPattern: "Any service account matching {pattern} can take on the role {role}: the trust policy accepts a pattern instead of one service account's name.",
    whereSumMissing: "Any service account of the cluster can take on the role {role}: the trust policy does not check the service account's name (it has no {sub} condition).",
    whereMissing: "This statement has no condition on {key}: any service account of the cluster passes.",
    whereProbeTitle: "What is darb-probe?",
    whereProbe:
      "A test name darb made up: a service account that is in none of your files. darb asked this trust whether {probe} may take on the role, and the answer was yes. Any new service account would get the same answer.",
    whereChange: "What to change",
    whereAfter: "After",
    whereAfterTf: "After, in Terraform",
    whereHclReplace: "Put this block in place of the condition block at {place}:",
    whereHclAdd: "Add this block inside the statement block at {place}:",
    whereVerified: "darb evaluated the change: darb-probe is refused.",
    whereKeeps: "These keep the role: {list}",
    wherePlaceholder: "No service account in your files uses this role: put yours in place of NAMESPACE and SERVICE_ACCOUNT.",
    whereBreaksTitle: "What may break",
    whereBreaks:
      "A pod whose service account is not listed loses this role: its AWS calls fail with AccessDenied. Before you apply, check who takes on the role (in CloudTrail: the AssumeRoleWithWebIdentity events for this role).",
  },
  ar: {
    whereTitle: "أين المشكلة",
    whereCopy: "نسخ",
    whereCopied: "نُسخ بالقيم الكاملة، ومنها أرقام الحسابات التي تخفيها الصفحة. الصقه في طرفيتك أو محررك فقط، لا في مكان عام.",
    whereCopyFail: "رفض المتصفح الوصول إلى الحافظة: لم يُنسخ شيء.",
    whereResource: "المورد",
    wherePolicyKind: "نوع السياسة",
    whereKind_trust: "سياسة ثقة: من يُسمح له بتولّي هذا الدور",
    whereKind_identity: "سياسة هوية: ما يحق لهذه الهوية فعله",
    whereKind_resource: "سياسة مورد: من يحق له استخدام هذا المورد",
    whereKind_rbac: "صلاحيات RBAC في Kubernetes: ما يحق لهذا الحساب فعله في العنقود",
    whereFile: "في الملفات",
    whereLines: "الأسطر {a}–{b}",
    whereLine: "السطر {a}",
    whereOf: "المورد",
    whereConsole: "في AWS Console",
    whereRead: "اقرأها (قراءة فقط)",
    whereStatement: "الجملة {n} من {of}",
    whereNoSid: "بلا Sid",
    whereCause: "السطر المظلل يسمح لأي حساب خدمة بتولي الدور.",
    whereCurrent: "الحالي",
    whereSumAny: "أي حساب خدمة، في أي namespace من العنقود، يستطيع تولّي الدور {role}، لأن سياسة الثقة تقبل النمط {pattern} بدل اسم حساب خدمة محدد.",
    whereSumNs: "أي حساب خدمة في الـ namespace ‏{ns} يستطيع تولّي الدور {role}، لأن سياسة الثقة تقبل النمط {pattern} بدل اسم حساب خدمة محدد.",
    whereSumPattern: "أي حساب خدمة يطابق النمط {pattern} يستطيع تولّي الدور {role}، لأن سياسة الثقة تقبل نمطاً بدل اسم حساب خدمة محدد.",
    whereSumMissing: "أي حساب خدمة في العنقود يستطيع تولّي الدور {role}، لأن سياسة الثقة لا تتحقق من اسم حساب الخدمة (لا يوجد فيها شرط {sub}).",
    whereMissing: "لا شرط في هذه الجملة على {key}، فيمرّ أي حساب خدمة في العنقود.",
    whereProbeTitle: "ما darb-probe؟",
    whereProbe:
      "اسم اختباري اخترعه darb: حساب خدمة غير موجود في أي من ملفاتك. سأل darb سياسة الثقة هذه: هل تسمح لـ {probe} بتولّي الدور؟ فكان الجواب نعم. وسيكون الجواب نفسه لأي حساب خدمة جديد.",
    whereChange: "المطلوب تغييره",
    whereAfter: "بعد",
    whereAfterTf: "بعد، في Terraform",
    whereHclReplace: "ضع هذه الكتلة مكان كتلة condition في {place}:",
    whereHclAdd: "أضف هذه الكتلة داخل كتلة statement في {place}:",
    whereVerified: "قيّم darb التغيير من جديد: يُرفض darb-probe.",
    whereKeeps: "ويبقى الدور متاحاً لـ: {list}",
    wherePlaceholder: "لا يوجد في ملفاتك حساب خدمة يستخدم هذا الدور: ضع حسابك مكان NAMESPACE و SERVICE_ACCOUNT.",
    whereBreaksTitle: "ما قد يتعطل",
    whereBreaks:
      "أي pod يعمل بحساب خدمة غير مذكور هنا سيفقد هذا الدور، وستفشل طلباته إلى AWS بخطأ AccessDenied. قبل التطبيق تحقّق ممن يتولّى الدور (في CloudTrail: أحداث AssumeRoleWithWebIdentity لهذا الدور).",
  },
});

// whereCard: the card for finding f, or null when the report does not say
// where its problem is.
export function whereCard(f) {
  const w = f.where;
  if (!w) {
    return null;
  }
  const facts = el("dl", { cls: "where-facts" });
  const row = (label, ...value) => facts.append(el("dt", { text: label }), el("dd", {}, ...value));
  row(t("whereResource"), ltr(w.resource, "mono"));
  row(t("wherePolicyKind"), t("whereKind_" + w.policy_kind));
  const files = [];
  for (const s of w.statements || []) {
    if (s.location && s.location.file) {
      files.push(fileLine(s.location));
    }
  }
  if (f.location && f.location.file) {
    files.push(el("span", { cls: "where-of" }, fileLine(f.location), " · ", t("whereOf")));
  }
  if (files.length) {
    row(t("whereFile"), el("div", { cls: "where-files" }, ...files));
  }
  if ((w.console || []).length) {
    row(t("whereConsole"), ltr(w.console.join(" › "), "mono"));
  }
  if ((w.read_command || []).length) {
    row(t("whereRead"), command(w.read_command));
  }
  const card = el(
    "section",
    { cls: "panel where-card" },
    el("div", { cls: "panel-head" }, el("h2", { cls: "section-title", text: t("whereTitle") })),
    el("p", { cls: "where-summary" }, ...summary(w)),
    facts,
  );
  for (const s of w.statements || []) {
    card.append(statement(s));
  }
  if (w.probe) {
    card.append(el("div", { cls: "where-probe" }, el("h3", { cls: "fact-title", text: t("whereProbeTitle") }), el("p", {}, ...tx("whereProbe", { probe: ltr(w.probe, "mono") }))));
  }
  return card;
}

// changeCard: the change, before and after, and what it may break; null
// when the report has none.
export function changeCard(f) {
  const w = f.where;
  const stmts = ((w && w.statements) || []).filter((s) => s.after);
  if (!stmts.length) {
    return null;
  }
  const c = w.change || {};
  const card = el("section", { cls: "panel fix-panel where-change" }, el("div", { cls: "panel-head" }, el("h2", { cls: "section-title", text: t("whereChange") })));
  for (const s of stmts) {
    card.append(s.hcl ? hclAfter(s.hcl) : el("div", { cls: "where-after" }, el("h3", { cls: "fact-title", text: t("whereAfter") }), copyable(code(s.after, s.after_highlight, "add"), s.after)));
  }
  if (c.verified) {
    card.append(el("p", { cls: "verified where-verified", text: t("whereVerified") }));
  }
  if ((c.keeps || []).length) {
    card.append(el("p", { cls: "aside-text" }, ...tx("whereKeeps", { list: ltr(c.keeps.join(", "), "mono") })));
  }
  if (c.placeholder) {
    card.append(el("p", { cls: "aside-text", text: t("wherePlaceholder") }));
  }
  card.append(el("div", { cls: "where-warn" }, el("h3", { cls: "fact-title", text: t("whereBreaksTitle") }), el("p", { text: t("whereBreaks") })));
  return card;
}

// statement: a statement's number, Sid and JSON, its causing lines marked.
function statement(s) {
  const head = el(
    "div",
    { cls: "where-stmt-head" },
    el("h3", { cls: "fact-title" }, t("whereCurrent"), " · ", ...tx("whereStatement", { n: s.index + 1, of: s.of })),
    s.sid ? ltr("Sid: " + s.sid, "mono") : el("span", { cls: "hint", text: t("whereNoSid") }),
  );
  const note = s.missing ? el("p", { cls: "aside-text" }, ...tx("whereMissing", { key: ltr(s.missing, "mono") })) : el("p", { cls: "aside-text", text: t("whereCause") });
  return el("div", { cls: "where-stmt" }, head, copyable(code(s.json, s.highlight, "del"), s.json), note);
}

// code: JSON text, a line per element, the lines of marks (from 1) marked.
export function code(text, marks, kind) {
  const hl = new Set(marks || []);
  const lines = String(text).split("\n");
  return el(
    "pre",
    { cls: "where-code", attrs: { dir: "ltr" } },
    ...lines.map((line, i) => el("span", { cls: "code-line" + (hl.has(i + 1) ? " hl " + kind : ""), text: line || " " })),
  );
}

// copyable: a block shown as the page shows it (account IDs masked), with
// a button that copies raw, the report's full value, and says so: a
// person never copies a masked XXXX… into a policy or a command.
export function copyable(node, raw) {
  const note = el("p", { cls: "where-copied hint", attrs: { role: "status" } });
  const b = el("button", { cls: "ghost pressable small where-copy", attrs: { type: "button" }, text: t("whereCopy") });
  b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(String(raw));
      note.textContent = t("whereCopied");
    } catch {
      note.textContent = t("whereCopyFail");
    }
  });
  return el("div", { cls: "where-copyable" }, node, el("div", { cls: "where-copy-bar" }, b, note));
}

// command: a read-only command (argv) as a shell reads it, copyable.
export function command(argv) {
  const text = argv.map(quote).join(" ");
  return copyable(el("code", { cls: "where-cmd", attrs: { dir: "ltr" }, text }), text);
}

// fileLine: a file and its lines, and the address, left to right.
export function fileLine(l) {
  const lines = l.start_line ? (l.end_line && l.end_line !== l.start_line ? t("whereLines", { a: l.start_line, b: l.end_line }) : t("whereLine", { a: l.start_line })) : "";
  return el("span", { cls: "where-file" }, ltr(l.file, "mono"), lines ? " · " + lines : "", l.address ? el("span", {}, " · ", ltr(l.address, "mono")) : null);
}

// quote: an argument as a shell reads it (single quotes when needed).
export function quote(a) {
  return /^[\w./:=@+,-]+$/.test(a) ? a : "'" + String(a).replaceAll("'", "'\\''") + "'";
}

// hclAfter: the change as the Terraform file writes it: where it goes
// (the condition block it replaces, or the statement block to add it to)
// and the block, its new lines marked (a replacement keeps the variable
// as written).
function hclAfter(h) {
  const lines = String(h.text).split("\n");
  const marks = lines.map((l, i) => (!h.replace || /^\s*(test|values)\s*=/.test(l) ? i + 1 : 0)).filter(Boolean);
  return el(
    "div",
    { cls: "where-after" },
    el("h3", { cls: "fact-title", text: t("whereAfterTf") }),
    el("p", { cls: "aside-text" }, ...tx(h.replace ? "whereHclReplace" : "whereHclAdd", { place: fileLine(h.location) })),
    copyable(code(h.text, marks, "add"), h.text),
  );
}

// summary: who can take on the role and why, in plain words, from the
// report's own facts (the patterns that let them in, or the :sub
// condition the statement lacks).
function summary(w) {
  const role = ltr(String(w.resource).split("/").pop(), "mono");
  const stmts = w.statements || [];
  if (stmts.some((s) => s.missing)) {
    return tx("whereSumMissing", { role, sub: ltr(":sub", "mono") });
  }
  const p = stmts.flatMap((s) => s.admits || [])[0] || "";
  const pattern = ltr(p, "mono");
  const m = /^system:serviceaccount:([^:]*):(.*)$/.exec(p);
  if (p === "*" || (m && m[1] === "*" && m[2] === "*")) {
    return tx("whereSumAny", { role, pattern });
  }
  if (m && m[2] === "*" && !/[*?]/.test(m[1])) {
    return tx("whereSumNs", { role, pattern, ns: ltr(m[1], "mono") });
  }
  return tx("whereSumPattern", { role, pattern });
}
