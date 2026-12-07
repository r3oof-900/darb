// The Fixes screen (#/fixes): every distinct change of the attack paths'
// cheapest fixes, once each, with the paths whose fix includes it. The
// decisions (resolve steps: an unknown to decide, no permission changed)
// come first; then the changes, those in the most paths first; then the
// paths with no fix within the constraints. Each path links to its page.
// A decision closes nothing: it decides a path (intended, the path goes;
// not, it is confirmed and needs a change), and the summary (the server's,
// /fixes) counts decided paths apart from closed ones.

import { get } from "./api.js";
import { $, el, free } from "./dom.js";
import { num, ruleTitle, t } from "./i18n.js";
import { ensure, kicker, pills, present, sevChip, step } from "./findings.js";
import { isDecision, pathsText, stepKey } from "./overview.js";

// changes: the distinct changes of the paths' fixes, each with the paths
// whose fix includes it.
export function changes(paths) {
  const m = new Map();
  for (const f of paths) {
    for (const s of f.fix || []) {
      const k = stepKey(s);
      if (!m.has(k)) {
        m.set(k, { key: k, step: s, paths: [] });
      }
      const c = m.get(k);
      if (!c.paths.includes(f)) {
        c.paths.push(f);
      }
    }
  }
  return [...m.values()];
}

// draw draws the Fixes screen; loadedAt: when the server loaded the report.
export async function draw(loadedAt) {
  const [d, fx] = await Promise.all([ensure(), get("/api/v1/fixes")]);
  const paths = d.findings.filter((f) => f.kind === "path");
  const root = $("view-findings");
  if (!paths.length) {
    root.replaceChildren(...present(head(loadedAt, null), el("p", { cls: "panel notice", text: t("noPathsFix") })));
    return;
  }
  const all = changes(paths);
  const order = (a, b) => b.paths.length - a.paths.length || (a.step.cost || 0) - (b.step.cost || 0);
  const decide = all.filter((c) => c.step.fix_kind === "resolve").sort(order);
  const rest = all.filter((c) => c.step.fix_kind !== "resolve").sort(order);
  const noFix = paths.filter((f) => f.no_fix_within_constraints || !(f.fix || []).length);
  const sub = summaryText(fx.summary);
  root.replaceChildren(
    ...present(
      head(loadedAt, sub),
      decide.length ? section(t("decideFirst"), t("decideFirstNote"), decide, 1, "decide") : null,
      rest.length ? section(t("changesTitle"), t("changesNote"), rest, decide.length + 1, "") : null,
      noFix.length ? noFixSection(noFix) : null,
    ),
  );
}

// summaryText: "N changes close M of P attack paths · cost C", and the
// decisions apart: "· D decisions decide K paths".
export function summaryText(s) {
  const parts = [t("fixesSub", { n: num(s.changes), m: num(s.closed), p: num(s.paths), c: num(s.cost) })];
  if (s.decisions) {
    const key = s.decisions === 1 ? "decidesSubOne" : s.decisions === 2 ? "decidesSubTwo" : "decidesSubN";
    parts.push(t(key, { d: num(s.decisions), paths: pathsText(s.decided) }));
  }
  return parts.join(" · ");
}

function head(loadedAt, sub) {
  return el(
    "div",
    { cls: "view-head" },
    el("div", { cls: "view-head-text" }, kicker(loadedAt), sub ? el("p", { cls: "view-sub", text: sub }) : null),
  );
}

function section(title, note, list, first, cls) {
  return el(
    "section",
    { cls: ("panel fixes-section " + cls).trim() },
    el("div", { cls: "fixes-section-head" }, el("h2", { cls: "section-title", text: title }), el("p", { cls: "aside-text", text: note })),
    el("ol", { cls: "steps" }, ...list.map((c, i) => change(c, first + i))),
  );
}

// change: one change's card (as on a finding's page) and the paths whose
// fix includes it: whether it closes each alone or with other changes.
function change(c, n) {
  const li = step(c.step, n);
  const count = c.paths.length;
  li.querySelector(".step-body").append(
    el("span", { cls: "step-label", text: count === 1 ? t("inFixOfOne") : t("inFixOfN", { n: num(count) }) }),
    el(
      "div",
      { cls: "fix-paths" },
      ...c.paths.map((f) => (isDecision(c.step) ? pathLink(f, t("decidesIt"), "decides", t("decidesHint")) : closing(f, c.key))),
    ),
  );
  return li;
}

// closing: a path whose fix holds change key: closed by it alone, or with
// its other changes, or only after its decision (then it is decided, not
// closed).
function closing(f, key) {
  const steps = (f.fix || []).filter((s) => stepKey(s) !== key);
  const others = steps.filter((s) => !isDecision(s)).length;
  const decided = steps.some(isDecision);
  if (!others && !decided) {
    return pathLink(f, t("closesAlone"), "alone", "");
  }
  const note = [];
  if (others) {
    note.push(others === 1 ? t("withOther") : t("withOthers", { n: num(others) }));
  }
  if (decided) {
    note.push(t("afterDecision"));
  }
  return pathLink(f, note.join(" · "), decided ? "decides" : "", decided ? t("decidesHint") : "");
}

function pathLink(f, note, cls, hint) {
  return el(
    "a",
    { cls: "fix-path-link", attrs: { href: "#/findings/" + encodeURIComponent(f.fingerprint) } },
    sevChip(f),
    el("span", { cls: "row-text" }, el("span", { cls: "row-title", text: ruleTitle(f.rule, f.title) }), pills(f)),
    note ? el("span", { cls: ("fix-path-note " + cls).trim(), attrs: { title: hint || null }, text: note }) : null,
  );
}

function noFixSection(list) {
  return el(
    "section",
    { cls: "panel fixes-section nofix" },
    el("div", { cls: "fixes-section-head" }, el("h2", { cls: "section-title", text: t("noFixShort") }), el("p", { cls: "aside-text", text: t("noFixNote") })),
    el(
      "div",
      { cls: "fix-paths" },
      ...list.map((f) => {
        const note = f.remediation && f.remediation.note;
        return el("div", { cls: "nofix-item" }, pathLink(f, "", "", ""), note ? free(note, "engine-note") : null);
      }),
    ),
  );
}
