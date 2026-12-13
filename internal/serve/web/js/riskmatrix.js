// The risk matrix of the paths: each path a point, its likelihood across
// and its impact up, both the engine's own factors (finding.factors, 0 to
// 1000). The bands are the severity bands of the score, exactly as the
// engine draws them: score = likelihood × impact ÷ 1000, critical from 700,
// high from 450, medium from 250, low from 100 (scoring.Severity). A path
// whose score was raised to high because it takes over an administrator
// (scoring.AdminFloor) sits below its band: it is drawn ringed, and says so.

import { el, svg } from "./dom.js";
import { extend, t } from "./i18n.js";
import { shortName } from "./pathmap.js";

extend({
  en: {
    rmTitle: "Risk matrix",
    rmSub: "Each path is a point: its likelihood across, its impact up, both from the engine's score. The bands are the severity bands: score = likelihood × impact ÷ 1000.",
    rmLikelihood: "Likelihood",
    rmImpact: "Impact",
    rmBands: "Critical ≥ 700 · High ≥ 450 · Medium ≥ 250 · Low ≥ 100 · Info below",
    rmFloor: "Ringed: its score was raised to 450 (high), because the path takes over an administrator.",
    rmPoint: "{name}: likelihood {l}, impact {i}, score {s} ({sev})",
    rmNone: "No path has a score yet.",
    rmCols: ["Path", "Likelihood", "Impact", "Score"],
  },
  ar: {
    rmTitle: "مصفوفة المخاطر",
    rmSub: "كل مسار نقطة: الاحتمالية أفقياً والأثر عمودياً، وكلاهما من درجة المحرك نفسها. والمناطق هي حدود الشدة: الدرجة = الاحتمالية × الأثر ÷ 1000.",
    rmLikelihood: "الاحتمالية",
    rmImpact: "الأثر",
    rmBands: "حرجة ≥ 700 · عالية ≥ 450 · متوسطة ≥ 250 · منخفضة ≥ 100 · معلومات دون ذلك",
    rmFloor: "النقطة المطوّقة: رُفعت درجتها إلى 450 (عالية) لأن المسار يسيطر على مسؤول.",
    rmPoint: "{name}: الاحتمالية {l}، الأثر {i}، الدرجة {s} ({sev})",
    rmNone: "لا يوجد مسار بدرجة بعد.",
    rmCols: ["المسار", "الاحتمالية", "الأثر", "الدرجة"],
  },
});

// The severity bands of the score (scoring.Severity), lowest first.
const BANDS = [
  [100, "low"],
  [250, "medium"],
  [450, "high"],
  [700, "critical"],
];

// band: the severity of a score, as scoring.Severity says it.
export function band(score) {
  let out = "info";
  for (const [min, name] of BANDS) {
    if (score >= min) {
      out = name;
    }
  }
  return out;
}

const SIZE = 300; // the plot, in px
const PAD = 34; // room for the axes

// x and y: a factor (0 to 1000) on the plot.
const x = (l) => PAD + (l / 1000) * SIZE;
const y = (i) => PAD / 2 + SIZE - (i / 1000) * SIZE;

// region: the points whose score is at least min: above the curve
// likelihood × impact = min × 1000, up to the top right corner.
function region(min) {
  const pts = [];
  for (let k = 0; k <= 100; k++) {
    const l = min + ((1000 - min) * k) / 100;
    pts.push(x(l).toFixed(1) + "," + y((min * 1000) / l).toFixed(1));
  }
  pts.push(x(1000) + "," + y(1000));
  return pts.join(" ");
}

// riskMatrix: the matrix of paths (findings of kind path with factors);
// one picked path is drawn larger. Each point opens its finding.
export function riskMatrix(paths, picked = "") {
  // A factor of 0 is left out of the JSON (omitempty): it is 0.
  const list = (paths || []).filter((p) => p.factors).map((p) => ({ ...p, factors: { ...p.factors, likelihood: p.factors.likelihood || 0, impact: p.factors.impact || 0 } }));
  const box = el("section", { cls: "panel risk-panel" }, el("div", { cls: "panel-head" }, el("h2", { cls: "section-title", text: t("rmTitle") })), el("p", { cls: "hint", text: t("rmSub") }));
  if (!list.length) {
    box.append(el("p", { cls: "empty", text: t("rmNone") }));
    return box;
  }
  const w = PAD + SIZE + 22;
  const h = SIZE + PAD + PAD / 2;
  const plot = svg("svg", { cls: "risk-matrix", attrs: { viewBox: "0 0 " + w + " " + h, width: w, height: h, role: "img", "aria-label": t("rmTitle") } });
  plot.append(svg("rect", { cls: "rm-band info", attrs: { x: x(0), y: y(1000), width: SIZE, height: SIZE } }));
  for (const [min, name] of BANDS) {
    plot.append(svg("polygon", { cls: "rm-band " + name, attrs: { points: region(min) } }));
  }
  for (const v of [0, 250, 500, 750, 1000]) {
    plot.append(
      svg("line", { cls: "rm-grid", attrs: { x1: x(v), y1: y(0), x2: x(v), y2: y(1000) } }),
      svg("line", { cls: "rm-grid", attrs: { x1: x(0), y1: y(v), x2: x(1000), y2: y(v) } }),
      svg("text", { cls: "rm-tick", attrs: { x: x(v), y: y(0) + 14, "text-anchor": "middle" }, text: String(v) }),
      svg("text", { cls: "rm-tick", attrs: { x: x(0) - 5, y: y(v) + 4, "text-anchor": "end" }, text: String(v) }),
    );
  }
  const floored = [];
  // The picked one last, so it is drawn on top.
  const order = [...list].sort((a, b) => (a.fingerprint === picked) - (b.fingerprint === picked));
  for (const p of order) {
    const f = p.factors;
    const raised = p.score > Math.trunc((f.likelihood * f.impact) / 1000); // scoring.AdminFloor
    if (raised) {
      floored.push(p);
    }
    const name = shortName(p.entry) + " → " + shortName(p.jewel);
    const label = t("rmPoint", { name, l: f.likelihood, i: f.impact, s: p.score, sev: t("sevWord_" + p.severity) });
    const a = svg("a", { cls: "rm-point " + p.severity + (raised ? " raised" : "") + (p.fingerprint === picked ? " picked" : ""), attrs: { href: "#/findings/" + encodeURIComponent(p.fingerprint), "aria-label": label } });
    a.append(svg("title", { text: label }), svg("circle", { attrs: { cx: x(f.likelihood), cy: y(f.impact), r: p.fingerprint === picked ? 8 : 6 } }));
    plot.append(a);
  }
  const axisX = el("div", { cls: "rm-axis-x", text: t("rmLikelihood") + " →" });
  const axisY = el("div", { cls: "rm-axis-y", text: t("rmImpact") + " ↑" });
  const rows = [...list].sort((a, b) => b.score - a.score).slice(0, 8);
  const table = el(
    "table",
    { cls: "table rm-table" },
    el("thead", {}, el("tr", {}, t("rmCols").map((h) => el("th", { text: h })))),
    el(
      "tbody",
      {},
      rows.map((p) =>
        el(
          "tr",
          {},
          el("td", {}, el("a", { cls: "mono", attrs: { href: "#/findings/" + encodeURIComponent(p.fingerprint), dir: "ltr" }, text: shortName(p.entry) + " → " + shortName(p.jewel) })),
          el("td", { cls: "mono", text: String(p.factors.likelihood) }),
          el("td", { cls: "mono", text: String(p.factors.impact) }),
          el("td", {}, el("span", { cls: "sev " + p.severity, text: String(p.score) })),
        ),
      ),
    ),
  );
  box.append(el("div", { cls: "rm-body" }, el("div", { cls: "rm-wrap", attrs: { dir: "ltr" } }, axisY, el("div", { cls: "rm-plot" }, plot, axisX)), el("div", { cls: "table-scroll rm-list" }, table)), el("p", { cls: "hint", text: t("rmBands") }));
  if (floored.length) {
    box.append(el("p", { cls: "hint", text: t("rmFloor") }));
  }
  return box;
}
