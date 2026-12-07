// The overview's cards: the KPIs (from the report's summary, /paths and
// /fixes), the most dangerous paths, and the fix of the selected path.

import { $, chain, el, icon, setVars, shown, withIDs } from "./dom.js";
import { configure } from "./export.js";
import { num, reducedMotion, ruleTitle, t } from "./i18n.js";
import { shortName } from "./pathmap.js";

const SHOWN_PATHS = 6;

// stepKey: one change, whichever paths it is in.
export function stepKey(s) {
  return [s.edge, s.side, s.fix_kind, s.policy].join("\u0000");
}

// changes: the distinct changes of every path's fix (their costs). A
// decision is no change: it closes nothing.
function changes(fixes) {
  const m = new Map();
  for (const f of fixes) {
    for (const s of f.fix || []) {
      if (!isDecision(s)) {
        m.set(stepKey(s), s.cost || 0);
      }
    }
  }
  return [...m.values()];
}

// isDecision: a resolve step: it decides an unknown and changes nothing.
// Decided intended, the path goes; decided not, it is confirmed and needs
// a change. So it never closes a path.
export function isDecision(s) {
  return s.fix_kind === "resolve";
}

// pathsText: "1 path", "N paths", in the page language's grammar (Arabic:
// one, two, 3 to 10, 11 and more).
export function pathsText(n) {
  if (n === 1) {
    return t("closesOne");
  }
  if (n === 2) {
    return t("closesTwo");
  }
  return t(n % 100 >= 3 && n % 100 <= 10 ? "closesFew" : "closesN", { n: num(n) });
}

// kpis draws the four cards. data: {summary, gaps, total, paths, fixes,
// fixSummary} (gaps: the report's coverage gaps, from /status; fixSummary:
// /fixes's summary, decisions apart from changes).
export function kpis(data, animate) {
  const s = data.summary;
  const sev = s.by_severity || {};
  const crit = sev.critical || 0;
  const gaps = data.gaps || 0;
  const costs = changes(data.fixes).sort((a, b) => b - a);
  const fs = data.fixSummary || { closed: 0, decisions: 0 };
  const changesNote = fs.decisions
    ? t(fs.decisions === 1 ? "kpiChangesDecideOne" : fs.decisions === 2 ? "kpiChangesDecideTwo" : "kpiChangesDecideN", {
        paths: pathsText(fs.closed),
        d: num(fs.decisions),
      })
    : t("kpiChangesNote", { n: num(s.findings) });
  const cards = [
    {
      cls: "red",
      icon: "route",
      label: t("kpiPaths"),
      value: data.total,
      note: s.unconfirmed ? t("kpiPathsSome", { n: num(s.unconfirmed) }) : t("kpiPathsAll"),
      bars: data.paths.slice(0, 12).map((p) => p.score),
    },
    {
      cls: "crit",
      icon: "warn",
      label: t("kpiCrit"),
      value: crit,
      note: crit ? t("kpiCritSome") : t("kpiCritNone"),
      bars: ["critical", "high", "medium", "low", "info"].map((k) => sev[k] || 0),
    },
    {
      cls: "",
      icon: "wrench",
      label: t("kpiChanges"),
      value: costs.length,
      note: changesNote,
      bars: costs.slice(0, 12),
    },
    {
      // 0: blue, no gaps; more: amber, and a link to their details.
      cls: gaps ? "amber" : "",
      icon: gaps ? "warn" : "shieldCheck",
      label: t("kpiGaps"),
      value: gaps,
      note: gaps ? t("kpiGapsSome") : t("kpiGapsNone"),
      bars: null,
      action: gaps
        ? el("a", { cls: "link-button", attrs: { href: "#/findings?gaps" }, text: t("details") })
        : null,
    },
  ];
  const box = $("kpis");
  box.replaceChildren(...cards.map(card));
  countUp(box, cards, animate && !reducedMotion());
}

function card(c) {
  const bars = c.bars ? (c.bars.length ? c.bars : [0]).map((_, i) => el("span", { cls: i === 0 ? "on" : "" })) : [];
  return el(
    "div",
    { cls: "panel kpi lift " + c.cls },
    el(
      "div",
      { cls: "kpi-head" },
      el("span", { cls: "kpi-label", text: c.label }),
      el("span", { cls: "kpi-icon" }, icon(c.icon, 17)),
    ),
    el("span", { cls: "kpi-value", text: "0" }),
    c.bars ? el("div", { cls: "kpi-bars", attrs: { "aria-hidden": "true" } }, bars) : el("div", { cls: "kpi-action" }, c.action),
    el("span", { cls: "kpi-note", text: c.note }),
  );
}

// countUp brings the values and bars up from zero (the design's opening
// motion), or sets them at once.
function countUp(box, cards, animate) {
  const nodes = [...box.children];
  const set = (k) => {
    cards.forEach((c, i) => {
      nodes[i].querySelector(".kpi-value").textContent = num(Math.round(c.value * k)) + (c.suffix || "");
      if (!c.bars) {
        return;
      }
      const max = Math.max(1, ...c.bars);
      [...nodes[i].querySelectorAll(".kpi-bars span")].forEach((b, j) => {
        setVars(b, { "--h": Math.max(3, Math.round(22 * ((c.bars[j] || 0) / max) * k)) + "px" });
      });
    });
  };
  if (!animate) {
    set(1);
    return;
  }
  const start = performance.now();
  const step = (now) => {
    const p = Math.min(1, (now - start) / 800);
    set(1 - Math.pow(1 - p, 3));
    if (p < 1) {
      requestAnimationFrame(step);
    }
  };
  requestAnimationFrame(step);
}

// matches: a path the search box finds (its title in either language,
// entry, jewel or rule).
function matches(p, q) {
  if (!q) {
    return true;
  }
  return [p.title, ruleTitle(p.rule, p.title), p.entry, p.jewel, p.rule].some((v) => String(v || "").toLowerCase().includes(q));
}

// paths draws the most dangerous paths (those the search finds).
export function paths(list, selected, query, pick) {
  const box = $("paths");
  const q = query.trim().toLowerCase();
  const rows = list.filter((p) => matches(p, q)).slice(0, SHOWN_PATHS);
  if (!rows.length) {
    box.replaceChildren(el("p", { cls: "empty", text: t("noPaths") }));
    return;
  }
  box.replaceChildren(
    ...rows.map((p) =>
      el(
        "button",
        {
          cls: "row",
          attrs: { type: "button", "aria-pressed": String(p.fingerprint === selected) },
          on: { click: () => pick(p.fingerprint === selected ? "" : p.fingerprint) },
        },
        el("span", { cls: "sev " + p.severity, text: (t("sev")[p.severity] || p.severity) + " " + p.score }),
        el(
          "span",
          { cls: "row-text" },
          el("span", { cls: "row-title", text: ruleTitle(p.rule, p.title) }),
          chain(pathName(p.entry, p.jewel), "row-path mono trunc"),
        ),
        el("span", { cls: "chev flip" }, icon("chev", 14)),
      ),
    ),
  );
}

// fix draws the fix card of path p (its /fixes entry f) among all fixes.
// The change's verb, in the page's language, is a line of its own; the
// engine's words (its suggestion, or the policy or question the change
// names) are a left-to-right block of their own: Arabic and the engine's
// English never share a line.
export function fix(p, f, all) {
  shown($("fix"), Boolean(p && f));
  if (!p || !f) {
    return;
  }
  $("fix-title").textContent = ruleTitle(p.rule, p.title);
  $("fix-path").replaceChildren(chain(pathName(p.entry, p.jewel), "mono"));
  const rem = f.remediation;
  shown($("fix-verified"), Boolean(rem && (rem.fixes || []).some((x) => x.verified_in_memory)));
  const steps = f.fix || [];
  configure($("apply"), p.fingerprint, !f.no_fix_within_constraints && steps.length > 0);
  const cost = $("fix-cost");
  if (f.no_fix_within_constraints || !steps.length) {
    $("fix-verb").textContent = t("noFix");
    shown($("fix-text"), false);
    shown($("fix-more"), false);
    cost.textContent = "—";
    cost.removeAttribute("title");
    cost.classList.remove("decision");
    $("fix-closes-label").dataset.t = "closes";
    $("fix-closes-label").textContent = t("closes");
    $("fix-closes").textContent = "—";
    $("fix-closes").removeAttribute("title");
    return;
  }
  $("fix-verb").textContent = verb(steps[0].fix_kind);
  const suggestion = rem && (rem.fixes || []).map((x) => x.suggestion).find(Boolean);
  shown($("fix-text"), true);
  $("fix-text").replaceChildren(...withIDs(suggestion || engineWords(steps[0])));
  shown($("fix-more"), steps.length > 1);
  $("fix-more").textContent = t("fixMore", { n: num(steps.length - 1) });
  costText(cost, f);
  // A fix that holds a decision closes nothing: it decides the paths.
  const decides = steps.some(isDecision);
  const label = $("fix-closes-label");
  label.dataset.t = decides ? "decides" : "closes";
  label.textContent = t(label.dataset.t);
  const value = $("fix-closes");
  value.textContent = pathsText(closes(f, all));
  if (decides) {
    value.setAttribute("title", t("decidesHint"));
  } else {
    value.removeAttribute("title");
  }
}

// verb: a change's kind as a verb (Narrow, Revoke, Decide).
export function verb(kind) {
  const v = t("fixVerb_" + kind);
  return v === "fixVerb_" + kind ? kind : v;
}

// engineWords: what a change names in the engine's words: the question a
// resolve step decides, else the policy.
export function engineWords(step) {
  return step.fix_kind === "resolve" ? step.resolve || step.policy : step.policy;
}

// decision: a fix that changes no permission: it costs 0 and its every
// step decides an unknown (resolve).
export function decision(f) {
  const steps = f.fix || [];
  return !(f.cut_cost > 0) && steps.length > 0 && steps.every((s) => s.fix_kind === "resolve");
}

// costText writes a fix's cost into node: the number, or "Decision" (with
// a hint saying why) when the fix changes no permission.
export function costText(node, f) {
  if (decision(f)) {
    node.textContent = t("decision");
    node.setAttribute("title", t("decisionHint"));
    node.classList.add("decision");
    return;
  }
  node.textContent = num(f.cut_cost || 0);
  node.removeAttribute("title");
  node.classList.remove("decision");
}

// closes: the paths whose whole fix is in this one (applying this fix
// closes them too), this path included.
export function closes(f, all) {
  const mine = new Set((f.fix || []).map(stepKey));
  return all.filter((o) => (o.fix || []).length && o.fix.every((s) => mine.has(stepKey(s)))).length;
}

// badge: the findings count on the side's Findings tab.
export function badge(n) {
  const b = $("findings-badge");
  shown(b, n > 0);
  b.textContent = num(n);
}

// alerts: the bell's dot and label (the critical count).
export function alerts(crit) {
  shown($("alert-dot"), crit > 0);
  $("alerts").setAttribute("aria-label", crit > 0 ? t("alertsN", { n: num(crit) }) : t("alerts"));
}

// pathName: a path's names as shown (its entry and jewel, shortened).
export function pathName(entry, jewel) {
  return [shortName(entry), shortName(jewel)];
}
