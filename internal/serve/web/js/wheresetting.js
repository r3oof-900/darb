// The "Where is the problem" card of a posture finding other than
// DARB-POST-001: one plain sentence, then each setting that causes it
// (its value now, where it is written, or the object it belongs to, or the
// account's Console page and a read-only command), the change as it would
// be written, and what it may break. For DARB-POST-008, the statements that
// grant on every resource or to every principal, their lines marked. All
// of it is the report's (finding.where): the page invents no line and no
// value. Shown masked; each copy button copies the full value.

import { el, ltr } from "./dom.js";
import { t, tx } from "./i18n.js";
import { code, command, copyable, fileLine } from "./where.js";
import "./wsstrings.js";

// settingCard: the card for finding f, or null when its report says no
// setting and no statement.
export function settingCard(f) {
  const w = f.where;
  if (!w || (!(w.settings || []).length && !(w.statements || []).length)) {
    return null;
  }
  const card = el(
    "section",
    { cls: "panel where-card" },
    el("div", { cls: "panel-head" }, el("h2", { cls: "section-title", text: t("whereTitle") })),
    el("p", { cls: "where-summary" }, ...summary(f)),
  );
  if ((w.statements || []).length) {
    broad(card, w);
  }
  for (const s of w.settings || []) {
    card.append(setting(f, s));
  }
  if ((w.rbac || []).length) {
    card.append(rbac(w.rbac));
  }
  const change = el("div", { cls: "where-cut" }, el("h3", { cls: "fact-title", text: t("whereChange") }));
  for (const s of w.settings || []) {
    change.append(...after(f, s));
  }
  if ((w.statements || []).length) {
    const p = w.statements.some((s) => s.scope === "principal");
    change.append(el("p", { cls: "aside-text", text: t(p ? "wsNarrowPrincipal" : "wsNarrow") }));
  }
  change.append(el("div", { cls: "where-warn" }, el("h3", { cls: "fact-title", text: t("whereBreaksTitle") }), el("p", { text: t("wsBreaks_" + f.rule) })));
  card.append(change);
  return card;
}

// summary: the rule's sentence, with the report's own names and values.
function summary(f) {
  const w = f.where;
  const s = (w.settings || [])[0] || {};
  const res = ltr(short(f.rule, w.resource || f.resource), "mono");
  const vals = {
    res,
    setting: ltr(s.name === "NetworkPolicy" ? "" : s.name + (s.value ? " = " + s.value : ""), "mono"),
    c: ltr(s.container || "", "mono"),
  };
  const stmts = w.statements || [];
  if (stmts.length) {
    vals.actions = ltr([...new Set(stmts.flatMap((x) => x.actions || []))].join(", "), "mono");
    return tx(stmts.every((x) => x.scope === "principal") ? "wsSum_DARB-POST-008p" : "wsSum_DARB-POST-008", vals);
  }
  if (f.rule === "DARB-POST-010") {
    vals.setting = ltr(w.settings.map((x) => x.name).join(", ") + " = false", "mono");
  }
  return tx("wsSum_" + f.rule, vals);
}

// short: a resource's name as a person says it: a workload's or key's
// last part, a bucket's name, a node group's cluster/name.
function short(rule, id) {
  const s = String(id || "");
  if (rule === "DARB-POST-005") {
    return s.replace(/^arn:[^:]*:s3:::/, "");
  }
  if (rule === "DARB-POST-002") {
    return s.split("/").slice(-2).join("/");
  }
  if (/^(k8s:|arn:)/.test(s)) {
    return s.split("/").pop();
  }
  return s;
}

// setting: one setting: its name, value now, the container it belongs to,
// and where it is written (its own lines, or the object it belongs to, or
// the documented default), or the account's Console page and read-only
// commands.
function setting(f, s) {
  const facts = el("dl", { cls: "where-facts" });
  const row = (label, ...value) => facts.append(el("dt", { text: label }), el("dd", {}, ...value));
  if (s.name !== "NetworkPolicy") {
    row(t("wsSetting"), ltr(s.name, "mono"));
    row(t("wsNow"), ltr(s.value, "mono"));
    row(t("wsWant"), ltr(s.want, "mono"));
  }
  if (s.container) {
    row(t("wsContainer"), ltr(s.container, "mono"));
  }
  if (s.location && s.location.file) {
    row(t("wsWrittenAt"), fileLine(s.location));
  } else if (s.default) {
    row(t("wsWrittenAt"), el("span", {}, ...tx("wsNotWritten", { value: ltr(s.value, "mono"), key: ltr(s.default, "mono") })));
  }
  if (s.block && s.block.file && s.lang === "yaml") {
    row(t("wsDefinedIn"), fileLine(s.block));
  }
  if (s.created) {
    row(t("wsKey"), el("span", {}, ...tx("wsKeyDates", { created: ltr(s.created, "mono"), used: s.last_used ? ltr(s.last_used, "mono") : t("wsNever") })));
  }
  if ((s.console || []).length) {
    row(t("whereConsole"), ltr(s.console.join(" › "), "mono"));
  }
  if ((s.read_commands || []).length) {
    row(t("whereRead"), el("div", { cls: "where-files" }, ...s.read_commands.map(command)));
  }
  const box = el("div", { cls: "where-stmt" }, facts);
  if (s.name === "NetworkPolicy") {
    box.append(el("p", { cls: "aside-text", text: t("wsNoPolicy") }));
  }
  return box;
}

// after: the setting as it would be written and where it goes: in place
// of its line, inside its block or the pod spec, as a new object; or, for
// an account, the Console page to change it in.
function after(f, s) {
  const out = [];
  const place = (l) => fileLine(l);
  if (s.after) {
    let lead;
    if (s.name === "NetworkPolicy") {
      lead = tx("wsNewObject", {});
    } else if (s.lang === "yaml" && s.container) {
      lead = tx("wsAddContainer", { c: ltr(s.container, "mono"), place: place(s.block) });
    } else if (s.lang === "yaml") {
      lead = tx("wsAddPod", { place: place(s.block) });
    } else if (s.location && s.location.file && s.location.start_line) {
      lead = tx("wsReplaceLine", { line: s.location.start_line, file: place({ file: s.location.file, address: s.location.address }) });
    } else if (s.block && (s.block.file || s.block.address)) {
      lead = tx("wsAddBlock", { place: place(s.block) });
    } else {
      lead = tx("wsSetConfig", {});
    }
    const lines = String(s.after).split("\n");
    const marks = s.name === "NetworkPolicy" ? lines.map((_, i) => i + 1) : [lines.length];
    out.push(el("h3", { cls: "fact-title", text: t("whereAfter") }), el("p", { cls: "aside-text" }, ...lead), copyable(code(s.after, marks, "add"), s.after));
  } else if (f.rule === "DARB-POST-009" && (s.console || []).length) {
    out.push(el("p", { cls: "aside-text" }, ...tx("wsDeleteKey", { path: ltr(s.console.join(" › "), "mono") })));
  } else if ((s.console || []).length) {
    out.push(el("p", { cls: "aside-text" }, ...tx("wsConsoleChange", { path: ltr(s.console.join(" › "), "mono") })));
  }
  return out;
}

// rbac: the RBAC grants that give the service account its permissions,
// each with where its binding is written.
function rbac(grants) {
  const list = el("ul", { cls: "where-files" });
  for (const g of grants) {
    const role = [g.role_kind, g.role_name].filter(Boolean).join("/");
    list.append(el("li", {}, role ? ltr(role, "mono") : null, g.location && g.location.file ? el("span", {}, role ? " · " : "", fileLine(g.location)) : null));
  }
  return el("div", { cls: "where-stmt" }, el("h3", { cls: "fact-title", text: t("wsRBAC") }), list);
}

// broad: DARB-POST-008's statements, each with its Resource (or Principal)
// lines marked and where it is written, and the entry points that reach
// the principal.
function broad(card, w) {
  for (const s of w.statements) {
    const facts = el("dl", { cls: "where-facts" });
    const row = (label, ...value) => facts.append(el("dt", { text: label }), el("dd", {}, ...value));
    row(t("whereStatement", { n: s.index + 1, of: s.of }), ltr(s.policy || w.policy, "mono"), s.sid ? el("span", {}, " · ", ltr("Sid: " + s.sid, "mono")) : null);
    if (s.location && s.location.file) {
      row(t("wsWrittenAt"), fileLine(s.location));
    }
    if ((s.console || []).length) {
      row(t("whereConsole"), ltr(s.console.join(" › "), "mono"));
    }
    if ((s.read_commands || []).length) {
      row(t("whereRead"), el("div", { cls: "where-files" }, ...s.read_commands.map(command)));
    }
    const note = tx(s.scope === "principal" ? "wsGrantsPrincipal" : "wsGrantsLine", { actions: ltr((s.actions || []).join(", "), "mono") });
    card.append(el("div", { cls: "where-stmt" }, facts, copyable(code(s.json, s.highlight, "del"), s.json), el("p", { cls: "aside-text" }, ...note)));
  }
  const reach = w.reach || [];
  card.append(
    el(
      "p",
      { cls: "where-place" },
      el("span", { cls: "where-label", text: t("wsReach") }),
      reach.length ? ltr(reach.map((r) => String(r).split("/").pop()).join(", "), "mono") : el("span", { text: t("wsReachNone") }),
    ),
  );
}
