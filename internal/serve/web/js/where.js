// A finding's "Where is the problem" card (the simple view): the resource
// and its policy's kind, the statement that causes it as JSON with the
// causing lines marked, where it is written (a file and its lines, or the
// AWS Console page and a read-only command), what darb-probe is, and the
// change, before and after, with what it may break. Everything shown is
// the report's (finding.where): the page invents no line and no value.

import { el, ltr } from "./dom.js";
import { extend, t, tx } from "./i18n.js";

extend({
  en: {
    whereTitle: "Where is the problem",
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
    whereCause: "Highlighted: the part that lets in a service account this trust was not written for.",
    whereMissing: "This statement has no condition on {key}: any service account of the cluster passes.",
    whereProbeTitle: "What is darb-probe?",
    whereProbe:
      "A test name darb made up: a service account that is in none of your files. darb asked this trust whether {probe} may take on the role, and the answer was yes. Any new service account would get the same answer.",
    whereChange: "What to change",
    whereBefore: "Before",
    whereAfter: "After",
    whereVerified: "darb evaluated the change: darb-probe is refused.",
    whereKeeps: "These keep the role: {list}",
    wherePlaceholder: "No service account in your files uses this role: put yours in place of NAMESPACE and SERVICE_ACCOUNT.",
    whereTfSub: "In Terraform: in this statement's condition block on {key}, set test to \"StringEquals\" and values to the exact service account.",
    whereTfAdd: "In Terraform: add a condition block to this statement: test \"StringEquals\", variable {key}, values the exact service account.",
    whereBreaksTitle: "What may break",
    whereBreaks:
      "A pod whose service account is not listed loses this role: its AWS calls fail with AccessDenied. Before you apply, check who takes on the role (in CloudTrail: the AssumeRoleWithWebIdentity events for this role).",
  },
  ar: {
    whereTitle: "أين المشكلة",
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
    whereCause: "الجزء المظلَّل هو ما يُدخل حساب خدمة لم تُكتب هذه الثقة من أجله.",
    whereMissing: "لا شرط في هذه الجملة على {key}، فيمرّ أي حساب خدمة في العنقود.",
    whereProbeTitle: "ما darb-probe؟",
    whereProbe:
      "اسم اختباري اخترعه darb: حساب خدمة غير موجود في أي من ملفاتك. سأل darb سياسة الثقة هذه: هل تسمح لـ {probe} بتولّي الدور؟ فكان الجواب نعم. وسيكون الجواب نفسه لأي حساب خدمة جديد.",
    whereChange: "المطلوب تغييره",
    whereBefore: "قبل",
    whereAfter: "بعد",
    whereVerified: "قيّم darb التغيير من جديد: يُرفض darb-probe.",
    whereKeeps: "ويبقى الدور متاحاً لـ: {list}",
    wherePlaceholder: "لا يوجد في ملفاتك حساب خدمة يستخدم هذا الدور: ضع حسابك مكان NAMESPACE و SERVICE_ACCOUNT.",
    whereTfSub: "في Terraform: في كتلة condition الخاصة بـ {key} في هذه الجملة، اجعل test يساوي \"StringEquals\" و values اسم حساب الخدمة بالضبط.",
    whereTfAdd: "في Terraform: أضف إلى هذه الجملة كتلة condition فيها test يساوي \"StringEquals\" و variable يساوي {key} و values اسم حساب الخدمة بالضبط.",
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
    row(t("whereRead"), el("code", { cls: "where-cmd", attrs: { dir: "ltr" }, text: w.read_command.map(quote).join(" ") }));
  }
  const card = el(
    "section",
    { cls: "panel where-card" },
    el("div", { cls: "panel-head" }, el("h2", { cls: "section-title", text: t("whereTitle") })),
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
    card.append(
      el(
        "div",
        { cls: "before-after" },
        el("div", { cls: "ba-side" }, el("h3", { cls: "fact-title", text: t("whereBefore") }), code(s.json, s.highlight, "del")),
        el("div", { cls: "ba-side" }, el("h3", { cls: "fact-title", text: t("whereAfter") }), code(s.after, s.after_highlight, "add")),
      ),
    );
    if (s.location && s.location.file) {
      card.append(el("p", { cls: "aside-text" }, ...tx(s.missing ? "whereTfAdd" : "whereTfSub", { key: ltr(subKey(s), "mono") })));
    }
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
    el("h3", { cls: "fact-title" }, ...tx("whereStatement", { n: s.index + 1, of: s.of })),
    s.sid ? ltr("Sid: " + s.sid, "mono") : el("span", { cls: "hint", text: t("whereNoSid") }),
  );
  const note = s.missing ? el("p", { cls: "aside-text" }, ...tx("whereMissing", { key: ltr(s.missing, "mono") })) : el("p", { cls: "aside-text", text: t("whereCause") });
  return el("div", { cls: "where-stmt" }, head, code(s.json, s.highlight, "del"), note);
}

// code: JSON text, a line per element, the lines of marks (from 1) marked.
function code(text, marks, kind) {
  const hl = new Set(marks || []);
  const lines = String(text).split("\n");
  return el(
    "pre",
    { cls: "where-code", attrs: { dir: "ltr" } },
    ...lines.map((line, i) => el("span", { cls: "code-line" + (hl.has(i + 1) ? " hl " + kind : ""), text: line || " " })),
  );
}

// fileLine: a file and its lines, and the address, left to right.
function fileLine(l) {
  const lines = l.start_line ? (l.end_line && l.end_line !== l.start_line ? t("whereLines", { a: l.start_line, b: l.end_line }) : t("whereLine", { a: l.start_line })) : "";
  return el("span", { cls: "where-file" }, ltr(l.file, "mono"), lines ? " · " + lines : "", l.address ? el("span", {}, " · ", ltr(l.address, "mono")) : null);
}

// quote: an argument as a shell reads it (single quotes when needed).
function quote(a) {
  return /^[\w./:=@+,-]+$/.test(a) ? a : "'" + String(a).replaceAll("'", "'\\''") + "'";
}

// subKey: the :sub condition key a statement's change names (its Missing
// key, or the last of its marked lines' keys).
function subKey(s) {
  if (s.missing) {
    return s.missing;
  }
  const lines = String(s.after).split("\n");
  const m = (s.after_highlight || []).map((n) => /^\s*"([^"]+)":/.exec(lines[n - 1] || "")).find(Boolean);
  return m ? m[1] : ":sub";
}
