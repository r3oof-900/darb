// The Findings screen (#/findings) and a finding's page (#/findings/<fp>):
// every finding of the loaded report, the coverage behind them, and for one
// finding its path, its cheapest fix step by step, the alternative and the
// evidence. Names stay left to right; the engine's own words (a policy, a
// suggestion, a gap's detail) are left-to-right blocks of their own, never
// inside an Arabic sentence.

import { get } from "./api.js";
import * as exporter from "./export.js";
import * as ai from "./llm.js";
import { $, el, free, icon, ltr, shown } from "./dom.js";
import { currentLang, num, ruleTitle, t, tx } from "./i18n.js";
import { costText, decision, engineWords, isDecision, verb } from "./overview.js";
import { shortName } from "./pathmap.js";
import { HIDE } from "./newscan.js";
import { gapsPlain, graphBlock, patchButtons } from "./pages.js";
import { badge, glossed, mode, pathTerms, sentence, toggle as viewToggle } from "./simple.js";
import { changeCard, whereCard } from "./where.js";
import { pathCard } from "./wherepath.js";
import { settingCard } from "./wheresetting.js";
import { riskMatrix } from "./riskmatrix.js";

const PAGE = 25;
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

// data: the loaded report's findings and coverage, read once per report.
let data = null;
const view = { sev: "all", query: "", sort: "severe", limit: PAGE, gaps: false };

// reset forgets the report read (a new one was loaded) and the view's
// choices that may not hold for it.
export function reset() {
  data = null;
  view.limit = PAGE;
}

// ensure: the report's findings and coverage (read once per report).
export async function ensure() {
  if (!data) {
    const [f, c] = await Promise.all([get("/api/v1/findings"), get("/api/v1/coverage")]);
    data = { summary: f.summary, findings: f.findings, lanes: f.lanes || {}, coverage: c };
  }
  return data;
}

// list draws the Findings screen; loadedAt: when the server loaded the
// report (RFC 3339); gaps: open the coverage gaps (the overview's link).
export async function list(loadedAt, gaps) {
  const d = await ensure();
  if (gaps) {
    view.gaps = true;
  }
  const root = $("view-findings");
  root.replaceChildren(
    head(d, loadedAt),
    el("section", { cls: "panel sev-panel" }, chips(d), distribution(d), coverage(d)),
    el("div", { cls: "view-bar" }, viewToggle(() => list(loadedAt, false))),
    toolbar(),
    el("div", { cls: "panel findings-list", attrs: { id: "findings-rows" } }),
    el("div", { cls: "findings-foot", attrs: { id: "findings-foot" } }),
  );
  rows(d);
  if (gaps) {
    const g = $("gap-list");
    if (g) {
      g.scrollIntoView({ block: "nearest" });
    }
  }
}

// kicker: "LAST SCAN · <when>", or nothing.
export function kicker(loadedAt) {
  return loadedAt ? el("span", { cls: "kicker", text: t("lastScan", { when: when(loadedAt) }) }) : null;
}

function head(d, loadedAt) {
  const s = d.summary;
  const paths = d.findings.filter((f) => f.kind === "path").length;
  const sub = [
    t("findingsSub", {
      findings: t("findingsN", { n: s.findings }),
      paths: t("attackPathsN", { n: paths }),
      settings: t("settingsN", { n: s.findings - paths }),
    }),
    s.unconfirmed ? t("subSome", { n: s.unconfirmed }) : t("subAll"),
  ].join(" · ");
  return el(
    "div",
    { cls: "view-head" },
    el(
      "div",
      { cls: "view-head-text" },
      kicker(loadedAt),
      el("p", { cls: "view-sub", text: sub }),
    ),
    el(
      "div",
      { cls: "view-actions" },
      goTo("#/history", t("compare")),
      goTo("#/reports", t("exportReport")),
    ),
  );
}

// when: a time in the page's language, in this machine's time zone.
function when(at) {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) {
    return at;
  }
  return d.toLocaleString(currentLang() === "ar" ? "ar-u-nu-latn" : "en", { dateStyle: "medium", timeStyle: "short" });
}

function counts(d) {
  const c = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of d.findings) {
    c[f.severity] = (c[f.severity] || 0) + 1;
  }
  return c;
}

function chips(d) {
  const c = counts(d);
  const ids = ["all", ...SEVERITIES.filter((s) => s !== "info" || c.info)];
  return el(
    "div",
    { cls: "chips", attrs: { role: "group" } },
    ...ids.map((id) =>
      el(
        "button",
        {
          cls: "chip " + id,
          attrs: { type: "button", "aria-pressed": String(view.sev === id) },
          on: {
            click: () => {
              view.sev = id;
              view.limit = PAGE;
              for (const b of document.querySelectorAll(".chips .chip")) {
                b.setAttribute("aria-pressed", String(b.classList.contains(view.sev)));
              }
              rows(d);
            },
          },
        },
        el("span", { cls: "chip-dot" }),
        id === "all" ? t("chipAll") : t("chips")[id],
        el("span", { cls: "chip-count", text: num(id === "all" ? d.findings.length : c[id]) }),
      ),
    ),
  );
}

// distribution: one bar, a segment per severity as wide as its share.
function distribution(d) {
  const c = counts(d);
  const total = Math.max(1, d.findings.length);
  return el(
    "div",
    { cls: "dist", attrs: { "aria-hidden": "true" } },
    ...SEVERITIES.filter((s) => c[s]).map((s) => el("span", { cls: s, vars: { "--w": ((100 * c[s]) / total).toFixed(2) + "%" } })),
  );
}

// coverage: complete, or the gaps (what the scan could not read), which
// open into a list; each gap's detail is the engine's own words.
function coverage(d) {
  const gaps = d.coverage.gaps || [];
  const truncated = d.findings.some((f) => f.paths_truncated);
  const notes = [gaps.length ? t("coverageGapsNote") : t("coverageOkNote")];
  if (truncated) {
    notes.push(t("truncatedNote"));
  }
  const box = el(
    "div",
    { cls: "coverage" + (gaps.length ? " gaps" : "") },
    el(
      "div",
      { cls: "coverage-head" },
      el(
        "span",
        { cls: "coverage-title" },
        icon(gaps.length ? "warn" : "shieldCheck", 15),
        gaps.length === 0 ? t("coverageOk") : t("coverageGaps", { n: gaps.length }),
      ),
      el("span", { cls: "coverage-note", text: notes.join(" ") }),
    ),
  );
  if (!gaps.length) {
    return box;
  }
  const listBox = mode() === "simple" ? gapsPlain(gaps) : el("ul", { cls: "gap-list" }, ...gaps.map(gap));
  listBox.id = "gap-list";
  shown(listBox, view.gaps);
  const toggle = el("button", {
    cls: "link-button",
    attrs: { type: "button", "aria-expanded": String(view.gaps), "aria-controls": "gap-list" },
    text: view.gaps ? t("hideGaps") : t("showGaps"),
    on: {
      click: () => {
        view.gaps = !view.gaps;
        shown(listBox, view.gaps);
        toggle.setAttribute("aria-expanded", String(view.gaps));
        toggle.textContent = view.gaps ? t("hideGaps") : t("showGaps");
      },
    },
  });
  box.querySelector(".coverage-head").append(toggle);
  box.append(listBox);
  return box;
}

function gap(g) {
  const where = g.file ? g.file + (g.line ? ":" + g.line : "") : [g.account, g.api].filter(Boolean).join(" · ");
  return el(
    "li",
    { cls: "gap" },
    el(
      "span",
      { cls: "gap-head" },
      ltr(g.kind, "gap-kind mono"),
      ltr([g.source, where, g.address].filter(Boolean).join(" · "), "gap-where mono trunc"),
    ),
    g.detail ? free(g.detail, "gap-detail") : null,
  );
}

function toolbar() {
  const input = el("input", {
    attrs: { type: "search", placeholder: t("searchFindings"), autocomplete: "off", value: view.query },
    on: {
      input: (e) => {
        view.query = e.target.value;
        view.limit = PAGE;
        rows(data);
      },
    },
  });
  const sort = el(
    "select",
    {
      attrs: { "aria-label": t("sortLabel") },
      on: {
        change: (e) => {
          view.sort = e.target.value;
          rows(data);
        },
      },
    },
    el("option", { attrs: { value: "severe", selected: view.sort === "severe" }, text: t("sortSevere") }),
    el("option", { attrs: { value: "rule", selected: view.sort === "rule" }, text: t("sortRule") }),
  );
  return el(
    "div",
    { cls: "toolbar" },
    el("label", { cls: "search wide" }, icon("search", 16), el("span", { cls: "sr-only", text: t("searchFindings") }), input),
    el("label", { cls: "sort" }, el("span", { cls: "sort-label", text: t("sortLabel") }), sort),
  );
}

// matches: a finding the search finds (its title in either language, a
// name on it, its rule or fingerprint).
function matches(f, q) {
  if (!q) {
    return true;
  }
  const names = [f.title, ruleTitle(f.rule, f.title), f.rule, f.fingerprint, f.entry, f.jewel, f.resource];
  for (const h of f.hops || []) {
    names.push(h.from, h.to);
  }
  return names.some((v) => String(v || "").toLowerCase().includes(q));
}

const rank = (s) => {
  const i = SEVERITIES.indexOf(s);
  return i < 0 ? SEVERITIES.length : i;
};

function sorted(d) {
  const q = view.query.trim().toLowerCase();
  const floor = localStorage.getItem(HIDE) || "";
  const visible = (f) => !floor || rank(f.severity) <= rank(floor);
  const out = d.findings.filter((f) => (view.sev === "all" || f.severity === view.sev) && visible(f) && matches(f, q));
  if (view.sort === "rule") {
    return out.sort((a, b) => a.rule.localeCompare(b.rule) || b.score - a.score);
  }
  return out.sort((a, b) => rank(a.severity) - rank(b.severity) || b.score - a.score);
}

function rows(d) {
  const all = sorted(d);
  const box = $("findings-rows");
  box.replaceChildren(...(all.length ? all.slice(0, view.limit).map(row) : [el("p", { cls: "empty", text: t("noFindings") })]));
  const foot = $("findings-foot");
  const n = Math.min(view.limit, all.length);
  const more =
    n < all.length
      ? el("button", {
          cls: "link-button",
          attrs: { type: "button" },
          text: t("showMore"),
          on: {
            click: () => {
              view.limit += PAGE;
              rows(d);
            },
          },
        })
      : null;
  foot.replaceChildren(...present(el("span", { text: t("showing", { n: num(n), m: num(d.findings.length) }) }), more));
}

// present: the nodes given, without the absent ones (replaceChildren and
// append would write null as text).
export function present(...nodes) {
  return nodes.filter((n) => n !== null && n !== undefined);
}

// names: a finding's names as pills: a path's entry and each node it
// reaches, or a setting's resource.
export function names(f) {
  if (f.kind === "path" && (f.hops || []).length) {
    return [f.hops[0].from, ...f.hops.map((h) => h.to)];
  }
  return [f.resource || f.jewel || f.entry].filter(Boolean);
}

// pills: a finding's names, left to right, each with its lane's icon (the
// map's: entry, identity, access, crown jewel), so two names alike (a
// workload and its service account) read apart; the full name, lane and
// kind are in the title.
export function pills(f) {
  const ns = names(f);
  const lanes = (data && data.lanes[f.fingerprint]) || [];
  const kinds = f.kind === "path" && (f.hops || []).length ? [f.hops[0].from_kind, ...f.hops.map((h) => h.to_kind)] : [];
  const kids = [];
  ns.forEach((n, i) => {
    if (i > 0) {
      kids.push(el("span", { cls: "pill-arrow", attrs: { "aria-hidden": "true" }, text: "→" }));
    }
    const last = f.kind === "path" && i === ns.length - 1;
    const lane = lanes[i];
    const title = [n, [lane ? t("kinds")[lane] : "", kinds[i] || ""].filter(Boolean).join(" · ")].filter(Boolean).join("\n");
    kids.push(
      el(
        "span",
        { cls: "pill mono" + (last ? " jewel" : ""), attrs: { title } },
        lane ? el("span", { cls: "pill-icon " + lane }, icon(lane, 11)) : null,
        el("span", { cls: "pill-name", text: shortName(n) }),
      ),
    );
  });
  return el("span", { cls: "pills", attrs: { dir: "ltr" } }, ...kids);
}

// fixSummary: a finding's fix in a few words (its verb and cost, or how
// many changes, or a decision).
export function fixSummary(f) {
  const steps = f.fix || [];
  if (f.kind !== "path") {
    return "—";
  }
  if (f.no_fix_within_constraints || !steps.length) {
    return t("noFixShort");
  }
  if (decision(f)) {
    return t("decision");
  }
  const head = steps.length === 1 ? verb(steps[0].fix_kind) : t("changesN", { n: steps.length });
  return head + " · " + num(f.cut_cost || 0);
}

export function sevChip(f) {
  return el("span", { cls: "sev " + f.severity, text: (t("sev")[f.severity] || f.severity) + " " + f.score });
}

function row(f) {
  const href = "#/findings/" + encodeURIComponent(f.fingerprint);
  if (mode() === "simple") {
    return el(
      "div",
      { cls: "finding-row simple" },
      badge(f),
      el("span", { cls: "row-text" }, el("span", { cls: "row-title" }, ...(f.kind === "path" ? sentence(f) : glossed(ruleTitle(f.rule, f.title))))),
      el("a", { cls: "primary pressable small", attrs: { href } }, t("fixIt")),
    );
  }
  return el(
    "div",
    { cls: "finding-row" },
    sevChip(f),
    el("span", { cls: "row-text" }, el("span", { cls: "row-title", text: ruleTitle(f.rule, f.title) }), pills(f)),
    el(
      "span",
      { cls: "row-fix" },
      el("span", { cls: "row-fix-label", text: t("fixLabel") }),
      el("span", { cls: "row-fix-text" + (decision(f) ? " decision" : ""), text: fixSummary(f) }),
    ),
    el("a", { cls: "ghost open", attrs: { href } }, t("open"), el("span", { cls: "flip" }, icon("chev", 13))),
  );
}

// ---------- One finding ----------

// detail draws the page of finding fp.
export async function detail(fp) {
  const d = await ensure();
  const root = $("view-findings");
  const f = d.findings.find((x) => x.fingerprint === fp);
  const back = el("a", { cls: "back", attrs: { href: "#/findings" } }, el("span", { cls: "back-chev" }, icon("chev", 14)), t("back"));
  if (!f) {
    root.replaceChildren(back, el("p", { cls: "panel notice", text: t("notFound") }));
    return;
  }
  const others = (f.also_fixes || []).length;
  const sub = [];
  if (f.kind === "path") {
    sub.push(el("span", {}, ...tx("entryIs", { entry: ltr(shortName(f.entry), "mono") })));
    if (others) {
      // A fix that holds a decision closes nothing: it decides the paths.
      const decides = (f.fix || []).some(isDecision);
      const text = t(decides ? "alsoDecides" : "alsoCloses", { n: others });
      sub.push(el("span", { text }));
    }
  } else if (f.resource) {
    sub.push(ltr(f.resource, "mono"));
  }
  const simple = mode() === "simple";
  const head = el(
    "div",
    { cls: "detail-head" },
    el("div", { cls: "detail-tags" }, simple ? badge(f) : sevChip(f), el("span", { cls: "status-chip " + f.status, text: t("status_" + f.status) }), viewToggle(() => detail(fp))),
    el("h2", { cls: "detail-title" }, ...(simple && f.kind === "path" ? sentence(f) : glossed(ruleTitle(f.rule, f.title)))),
    simple ? null : el("p", { cls: "detail-sub" }, ...join(sub, " · ")),
  );

  const pathStrip = f.kind === "path" ? strip(f, d.lanes[f.fingerprint] || []) : null;
  if (simple) {
    // The evidence, the names and the scores are folded under Technical details.
    const tech = el("details", { cls: "panel tech-details" }, el("summary", { text: t("techDetails") }), ...present(el("p", { cls: "detail-sub" }, ...join(sub, " · ")), pathStrip, facts(f), explanation(f), f.kind === "path" ? riskMatrix([f], f.fingerprint) : null, graphBlock()));
    // A setting whose report says where it is written: that card first,
    // then the change, before and after, full width (the JSON lines are
    // long, and their marked part is at their end).
    const where = f.kind === "path" ? pathCard(f) : f.rule === "DARB-POST-001" ? whereCard(f) : settingCard(f);
    const change = where && f.rule === "DARB-POST-001" ? changeCard(f) : null;
    if (where && f.kind !== "path") {
      root.replaceChildren(...present(back, head, where, change, el("aside", { cls: "detail-aside" }, aiBlock(f)), tech));
      return;
    }
    // A path whose report says where each step is: the card, then the
    // fix's buttons; the cheapest fix and the alternative, in the engine's
    // words, are technical details.
    if (where && f.kind === "path") {
      const noFix = f.no_fix_within_constraints || !(f.fix || []).length;
      tech.append(fixPanel(f, false), alternative(f));
      const acts = noFix ? null : el("section", { cls: "panel fix-actions-panel" }, fixActions(f));
      root.replaceChildren(...present(back, head, pathTerms(), where, acts, el("aside", { cls: "detail-aside" }, aiBlock(f)), tech));
      return;
    }
    const fix = f.kind === "path" ? fixPanel(f) : posturePanel(f);
    root.replaceChildren(...present(back, head, f.kind === "path" ? pathTerms() : null, where, el("div", { cls: "detail-grid" }, fix, el("aside", { cls: "detail-aside" }, aiBlock(f), f.kind === "path" ? alternative(f) : null)), tech));
    return;
  }
  const grid = el(
    "div",
    { cls: "detail-grid" },
    f.kind === "path" ? fixPanel(f) : posturePanel(f),
    el("aside", { cls: "detail-aside" }, aiBlock(f), f.kind === "path" ? alternative(f) : null, facts(f), explanation(f), graphBlock()),
  );
  root.replaceChildren(...present(back, head, pathStrip, grid));
}

// goTo: a button that opens another page of the panel.
function goTo(hash, label) {
  const b = el("button", { cls: "ghost", attrs: { type: "button" }, text: label });
  b.addEventListener("click", () => (location.hash = hash));
  return b;
}

function join(parts, sep) {
  const out = [];
  parts.forEach((p, i) => {
    if (i) {
      out.push(sep);
    }
    out.push(p);
  });
  return out;
}

// strip: the path, node by node, left to right in both languages: each
// node's lane (its icon and name), name and kind; each edge's kind (marked
// where the fix cuts it).
function strip(f, lanes) {
  const hops = f.hops || [];
  const ids = hops.length ? [hops[0].from, ...hops.map((h) => h.to)] : [];
  const kinds = hops.length ? [hops[0].from_kind, ...hops.map((h) => h.to_kind)] : [];
  const kids = [];
  ids.forEach((id, i) => {
    if (i > 0) {
      const h = hops[i - 1];
      kids.push(
        el(
          "div",
          { cls: "hop-edge" + (h.cut ? " cut " + h.cut : "") },
          el("span", { cls: "hop-edge-kind mono", text: h.kind }),
          el("span", { cls: "hop-edge-line" }),
        ),
      );
    }
    const lane = lanes[i] || "";
    kids.push(
      el(
        "div",
        { cls: "hop-node" + (i === ids.length - 1 ? " jewel" : ""), attrs: { title: id } },
        el("span", { cls: "hop-lane" }, lane ? icon(lane, 12) : null, lane ? t("kinds")[lane] : ""),
        el("span", { cls: "hop-name mono", text: shortName(id) }),
        el("span", { cls: "hop-kind mono", text: kinds[i] || "" }),
      ),
    );
  });
  // The scrolling box is left to right too, so it opens at the entry.
  return el("section", { cls: "panel hop-strip", attrs: { dir: "ltr" } }, el("div", { cls: "hop-row" }, ...kids));
}

// fixPanel: the cheapest fix, a step per change: the verb (a line of its
// own), the engine's words for it, the edge it breaks, what it needs
// along, and its side, kind and cost.
function fixPanel(f, actions = true) {
  const steps = f.fix || [];
  const rem = f.remediation;
  const verified = Boolean(rem && (rem.fixes || []).some((x) => x.verified_in_memory));
  const cost = el("span", { cls: "fix-cost-inline" });
  costText(cost, f);
  const panel = el(
    "section",
    { cls: "panel fix-panel" },
    el(
      "div",
      { cls: "panel-head" },
      el("h2", { cls: "section-title" }, t("cheapestFix"), " · ", steps.length ? cost : "—"),
      verified ? el("span", { cls: "verified" }, icon("check", 14), t("verified")) : null,
    ),
  );
  if (f.no_fix_within_constraints || !steps.length) {
    panel.append(el("p", { cls: "fix-verb", text: t("noFix") }));
    if (rem && rem.note) {
      panel.append(free(rem.note, "engine-note"));
    }
    return panel;
  }
  // Resolve steps first: decide the unknowns, then the rest holds.
  const ordered = [...steps].sort((a, b) => Number(b.fix_kind === "resolve") - Number(a.fix_kind === "resolve"));
  panel.append(el("ol", { cls: "steps" }, ...ordered.map((s, i) => step(s, i + 1))));
  // A decision closes nothing: say what deciding it does.
  if (ordered.some(isDecision)) {
    panel.append(el("p", { cls: "pending-note", text: t("decidesHint") }));
  }
  if (ordered.some(isDecision) && !ordered.every(isDecision)) {
    panel.append(el("p", { cls: "pending-note", text: t("pendingNote") }));
  }
  const words = rem ? (rem.fixes || []).map((x) => x.suggestion).filter(Boolean) : [];
  if (rem && rem.note) {
    words.push(rem.note);
  }
  if (words.length) {
    panel.append(el("div", { cls: "engine-says" }, el("span", { cls: "engine-label", text: t("engineSays") }), ...words.map((w) => free(w, "engine-note"))));
  }
  if (actions) {
    panel.append(fixActions(f));
  }
  return panel;
}

// fixActions: a fix's preview and export, its patch buttons, and the
// promise that nothing is written before the person confirms.
function fixActions(f) {
  return el(
    "div",
    { cls: "fix-actions" },
    exporter.button(f.fingerprint, true),
    patchButtons(f.fingerprint),
    el("span", { cls: "safety" }, icon("lock", 14), t("safety")),
  );
}

// step: one change as a numbered card: its verb (a line of its own), the
// engine's words for it, the edges it breaks, what it needs along, and its
// side, kind and cost.
export function step(s, n) {
  const sides = t("sides");
  const kinds = t("kindsFix");
  const meta = [sides[s.side] || s.side, kinds[s.fix_kind] || s.fix_kind, s.fix_kind === "resolve" && !s.cost ? t("decision") : t("costIs", { cost: num(s.cost || 0) })];
  const reqs = s.requires || [];
  return el(
    "li",
    { cls: "step" },
    el("span", { cls: "step-n", text: num(n) }),
    el(
      "div",
      { cls: "step-body" },
      el("span", { cls: "step-verb", text: verb(s.fix_kind) }),
      free(engineWords(s), "step-words"),
      el("span", { cls: "step-label", text: t("breaks") }),
      free((s.edges && s.edges.length ? s.edges : [s.edge]).join("\n"), "step-edge mono"),
      reqs.length ? el("span", { cls: "step-label", text: t("requires") }) : null,
      ...reqs.map((r) => free(requirement(r), "step-edge mono")),
      el("span", { cls: "step-meta", text: meta.join(" · ") }),
    ),
  );
}

// requirement: what a step needs along, in the engine's words (as the
// report's text has it).
function requirement(r) {
  const acts = r.remove || [];
  const list = acts.length < 2 ? acts.join("") : acts.slice(0, -1).join(", ") + " and " + acts[acts.length - 1];
  return "remove " + list + " from " + r.from + " on " + r.on + (r.unknown ? " (unknown: resolve first)" : "");
}

function posturePanel(f) {
  return el(
    "section",
    { cls: "panel fix-panel" },
    el("div", { cls: "panel-head" }, el("h2", { cls: "section-title", text: t("fixSetting") })),
    el("p", { cls: "fix-verb", text: t("postureFix") }),
    f.location && f.location.address ? free(f.location.address, "engine-note mono") : null,
  );
}

// alternative: the cheapest fix that shares no change with this one.
function alternative(f) {
  const alt = f.alternative_fix_detail || [];
  const box = el("section", { cls: "panel aside-block" });
  const title = el("h2", { cls: "section-title" }, t("alternative"));
  if (alt.length) {
    title.append(" · ", t("costIs", { cost: num(f.alternative_cost || 0) }));
  }
  box.append(title);
  if (!alt.length) {
    box.append(el("p", { cls: "aside-text", text: t("altNone") }));
    return box;
  }
  for (const s of alt) {
    box.append(el("span", { cls: "step-verb", text: verb(s.fix_kind) }), free(engineWords(s), "step-words"));
  }
  return box;
}

// facts: what would decide an unconfirmed path, the evidence, where it is.
function facts(f) {
  const blocks = [];
  if ((f.undecided || []).length) {
    blocks.push(block(t("undecided"), f.undecided));
  }
  if ((f.evidence || []).length) {
    blocks.push(block(t("evidence"), f.evidence));
  }
  const loc = f.location;
  if (loc && (loc.file || loc.arn || loc.address)) {
    const lines = loc.file ? loc.file + (loc.start_line ? ":" + loc.start_line + (loc.end_line && loc.end_line !== loc.start_line ? "-" + loc.end_line : "") : "") : "";
    blocks.push(block(t("location"), [[lines, loc.address].filter(Boolean).join(" · "), loc.arn, loc.api].filter(Boolean)));
  }
  return blocks.length ? el("section", { cls: "panel aside-block" }, ...blocks) : null;
}

function block(label, lines) {
  return el("div", { cls: "fact-block" }, el("h3", { cls: "fact-title", text: label }), ...lines.map((l) => free(l, "fact-line")));
}

// aiBlock: "Explain with AI" and, once asked, the model's explanation,
// above darb's own facts, which it changes in nothing.
function aiBlock(f) {
  const out = ai.outlet();
  return el("section", { cls: "panel aside-block ai-block" }, ai.button("finding", f.fingerprint, out), out);
}

// explanation: the report's explanation of f or, when it has none, the
// template (darb explain without --llm), asked in the page's language.
function explanation(f) {
  const x = f.explanation;
  if (!x) {
    const box = el("section", { cls: "panel aside-block" }, el("h2", { cls: "section-title", text: t("explanation") }), el("p", { cls: "hint", text: t("explLoading") }));
    get("/api/v1/findings/" + encodeURIComponent(f.fingerprint) + "/explanation?lang=" + currentLang())
      .then((e) => box.replaceWith(explained(e)))
      .catch(() => box.replaceChildren(el("h2", { cls: "section-title", text: t("explanation") }), el("p", { cls: "hint", text: t("explFailed") })));
    return box;
  }
  return explained(x);
}

function explained(x) {
  return el(
    "section",
    { cls: "panel aside-block" },
    el(
      "div",
      { cls: "panel-head" },
      el("h2", { cls: "section-title", text: t("explanation") }),
      el("span", { cls: "tag-small", text: x.ai_generated ? t("aiGenerated") : t("templateText") }),
    ),
    ...[x.summary, x.attack, x.fix].filter(Boolean).map((s) => free(s, "aside-text")),
  );
}
