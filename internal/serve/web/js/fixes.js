// The Fixes screen (#/fixes): every distinct change of the attack paths'
// cheapest fixes, once each, with the paths whose fix includes it. The
// decisions (resolve steps: an unknown to decide, no permission changed)
// come first; then the changes, those in the most paths first; then the
// paths with no fix within the constraints. Each path links to its page.

import { $, el, free } from "./dom.js";
import { num, ruleTitle, t } from "./i18n.js";
import { ensure, kicker, pills, present, sevChip, step } from "./findings.js";
import { stepKey } from "./overview.js";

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
  const d = await ensure();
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
  const total = rest.reduce((n, c) => n + (c.step.cost || 0), 0);
  const sub = t("fixesSub", { n: num(all.length), m: num(paths.length - noFix.length), p: num(paths.length), c: num(total) });
  root.replaceChildren(
    ...present(
      head(loadedAt, sub),
      decide.length ? section(t("decideFirst"), t("decideFirstNote"), decide, 1, "decide") : null,
      rest.length ? section(t("changesTitle"), t("changesNote"), rest, decide.length + 1, "") : null,
      noFix.length ? noFixSection(noFix) : null,
    ),
  );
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
      ...c.paths.map((f) => {
        const others = (f.fix || []).filter((s) => stepKey(s) !== c.key).length;
        const note = others === 0 ? t("closesAlone") : others === 1 ? t("withOther") : t("withOthers", { n: num(others) });
        return pathLink(f, note, others === 0);
      }),
    ),
  );
  return li;
}

function pathLink(f, note, alone) {
  return el(
    "a",
    { cls: "fix-path-link", attrs: { href: "#/findings/" + encodeURIComponent(f.fingerprint) } },
    sevChip(f),
    el("span", { cls: "row-text" }, el("span", { cls: "row-title", text: ruleTitle(f.rule, f.title) }), pills(f)),
    note ? el("span", { cls: "fix-path-note" + (alone ? " alone" : ""), text: note }) : null,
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
        return el("div", { cls: "nofix-item" }, pathLink(f, "", false), note ? free(note, "engine-note") : null);
      }),
    ),
  );
}
