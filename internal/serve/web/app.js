// darb serve's page: the overview. It trades the link's launch token for a
// session, then shows the loaded report (GET /api/v1/status, /paths, /fixes,
// /graph) and the live scan (its server-sent events). Everything is built
// with the DOM: nothing from the server is parsed as HTML.

import { APIError, exchange, get, hasSession } from "./js/api.js";
import { $, el, free, icon, ltr, maskAccounts, placeIcons, shown } from "./js/dom.js";
import { apply, onChange, setLang, setRules, setTheme, t, tx } from "./js/i18n.js";
import * as exporter from "./js/export.js";
import * as findings from "./js/findings.js";
import * as fixes from "./js/fixes.js";
import * as ai from "./js/llm.js";
import * as overview from "./js/overview.js";
import { riskMatrix } from "./js/riskmatrix.js";
import { draw, empty, fit } from "./js/pathmap.js";
import * as newscan from "./js/newscan.js";
import * as pages from "./js/pages.js";
import * as scan from "./js/scan.js";

const MAP_TOP = 6; // the map draws the most severe paths: as many as the list shows

const state = {
  status: null,
  data: null, // {summary, total, paths, fixes}
  graph: null, // the map's graph: the most severe paths, and the selected one
  top: null, // GET /api/v1/graph?top=MAP_TOP
  selected: "",
  query: "",
  firstLoad: true,
};

function notice(text, isError = true) {
  const n = $("notice");
  n.classList.toggle("error", isError);
  n.textContent = maskAccounts(text);
  shown(n, Boolean(text));
}

// gone: the link was used already, or the session lapsed (401). The page
// says only that, with how to get a new link; the rest of it is hidden,
// since nothing in it can work without a session.
function gone() {
  $("app").hidden = true;
  $("gone").replaceChildren(el("p", { cls: "gone-text" }, ...tx("linkGone", { cmd: ltr("darb serve", "mono") })));
  shown($("gone"), true);
}

// fail shows an error: the page's own words, then the server's or the
// browser's message as a left-to-right block of its own (never mixed into
// an Arabic sentence). A used link or a lapsed session: gone.
function fail(e) {
  if (e instanceof APIError && e.status === 401) {
    gone();
    return;
  }
  const n = $("notice");
  n.classList.add("error");
  n.replaceChildren(el("span", { cls: "notice-title", text: t("errorTitle") }), free(e.message || String(e)));
  shown(n, true);
}

// load reads the loaded report: its summary, its paths (up to 200, enough
// for the cards and the search) and their fixes, then draws.
async function load() {
  state.status = await get("/api/v1/status");
  exporter.setExportDir(state.status.export_dir);
  findings.reset();
  $("version").textContent = "darb " + state.status.version;
  scan.setAvailable(state.status.live_scans);
  if (!state.status.scan) {
    state.data = null;
    state.graph = null;
    draw0();
    await drawView();
    return;
  }
  const [paths, fixes] = await Promise.all([get("/api/v1/paths?limit=200"), get("/api/v1/fixes")]);
  state.data = {
    summary: state.status.scan,
    gaps: state.status.coverage_gaps || 0,
    total: paths.total,
    paths: paths.paths,
    fixes: fixes.fixes,
    fixSummary: fixes.summary,
  };
  if (state.selected && !paths.paths.some((p) => p.fingerprint === state.selected)) {
    state.selected = "";
  }
  await loadGraph();
  drawAll();
  state.firstLoad = false;
  await drawView();
}

// route: the view the address asks for: the overview (#/, or none), the
// findings (#/findings; ?gaps opens the coverage gaps), one finding
// (#/findings/<fingerprint>) or the fixes (#/fixes).
function route() {
  const h = location.hash;
  const m = /^#\/findings\/([^?]+)$/.exec(h);
  if (m) {
    return { view: "finding", fp: decodeURIComponent(m[1]) };
  }
  if (/^#\/findings(\?|$)/.test(h)) {
    return { view: "findings", gaps: h.endsWith("?gaps") };
  }
  if (h === "#/fixes") {
    return { view: "fixes" };
  }
  const page = /^#\/(settings|scan|summary|rules|doctor|reports|history)$/.exec(h);
  if (page) {
    return { view: page[1] };
  }
  return { view: "overview" };
}

// drawView shows the view the address asks for (the side's tab, the
// title; the search box is the overview's) and draws it.
async function drawView() {
  const r = route();
  const over = r.view === "overview";
  // The view not shown is inert too: none of its buttons or links is in
  // the Tab order or the accessibility tree.
  for (const [id, on] of [
    ["view-overview", over],
    ["view-findings", !over],
  ]) {
    shown($(id), on);
    $(id).inert = !on;
  }
  shown($("search-box"), over);
  for (const [id, on] of [
    ["nav-overview", over],
    ["nav-findings", r.view === "findings" || r.view === "finding"],
    ["nav-fixes", r.view === "fixes"],
    ["nav-settings", r.view === "settings"],
    ["nav-scan", r.view === "scan"],
    ["nav-summary", r.view === "summary"],
    ["nav-rules", r.view === "rules"],
    ["nav-doctor", r.view === "doctor"],
    ["nav-reports", r.view === "reports"],
    ["nav-history", r.view === "history"],
  ]) {
    if (on) {
      $(id).setAttribute("aria-current", "page");
    } else {
      $(id).removeAttribute("aria-current");
    }
  }
  const title = $("view-title");
  const titles = { scan: "nsTitle", summary: "sumTitle", rules: "rulesTitle", doctor: "docTitle", reports: "repTitle", history: "histTitle" };
  title.dataset.t = over ? "overview" : ["fixes", "settings"].includes(r.view) ? r.view : titles[r.view] || "findings";
  title.textContent = t(title.dataset.t);
  if (over) {
    if (state.data) {
      drawMap();
    }
    return;
  }
  if (r.view === "settings") {
    // Settings need no report.
    try {
      await ai.settings($("view-findings"));
    } catch (e) {
      fail(e);
    }
    return;
  }
  const box = $("view-findings");
  const pageOf = {
    scan: () => newscan.draw(box, started),
    summary: () => pages.summary(box, state.data),
    rules: () => pages.rules(box),
    doctor: () => pages.doctor(box),
    reports: () => pages.reports(box, Boolean(state.status && state.status.scan)),
    history: () => pages.history(box, () => load().then(() => (location.hash = "#/summary"))),
  };
  if (pageOf[r.view]) {
    try {
      await pageOf[r.view]();
    } catch (e) {
      fail(e);
    }
    return;
  }
  if (!state.status || !state.status.scan) {
    $("view-findings").replaceChildren(el("p", { cls: "panel notice", text: t("noReport") }));
    return;
  }
  try {
    if (r.view === "finding") {
      await findings.detail(r.fp);
    } else if (r.view === "fixes") {
      await fixes.draw(state.status.loaded_at);
    } else {
      await findings.list(state.status.loaded_at, r.gaps);
    }
  } catch (e) {
    fail(e);
  }
}

// loadGraph: the most severe paths (read once per report), with the
// selected path added when it is not one of them.
async function loadGraph(fresh = true) {
  if (!state.data || !state.data.total) {
    state.graph = null;
    state.top = null;
    return;
  }
  if (fresh || !state.top) {
    state.top = await get("/api/v1/graph?top=" + MAP_TOP);
  }
  const fp = state.selected;
  if (!fp || state.top.edges.some((e) => e.paths.includes(fp))) {
    state.graph = state.top;
    return;
  }
  state.graph = merge(state.top, await get("/api/v1/graph?path=" + encodeURIComponent(fp)));
}

// merge: graph a with b's nodes and edges added (an edge in both is on the
// paths of both).
function merge(a, b) {
  const nodes = [...a.nodes];
  const ids = new Set(nodes.map((n) => n.id));
  for (const n of b.nodes) {
    if (!ids.has(n.id)) {
      ids.add(n.id);
      nodes.push(n);
    }
  }
  const key = (e) => [e.from, e.to, e.kind, e.intended || ""].join("\u0000");
  const edges = new Map(a.edges.map((e) => [key(e), { ...e, paths: [...e.paths] }]));
  for (const e of b.edges) {
    const k = key(e);
    const have = edges.get(k);
    if (have) {
      have.paths = [...new Set([...have.paths, ...e.paths])];
      have.part = Boolean(have.part && e.part); // a hop of either is no part
    } else {
      edges.set(k, e);
    }
  }
  return { ...a, paths: [...new Set([...(a.paths || []), ...(b.paths || [])])], nodes, edges: [...edges.values()] };
}

// draw0: no report loaded.
function draw0() {
  $("kpis").replaceChildren();
  $("risk").replaceChildren();
  shown($("ai-panel"), false);
  $("paths").replaceChildren(el("p", { cls: "empty", text: t("noReport") }));
  empty($("map"), t("noReport"));
  overview.fix(null, null, []);
  overview.badge(0);
  overview.alerts(0);
  shown($("show-top"), false);
  status();
}

function drawAll() {
  if (!state.data) {
    draw0();
    return;
  }
  const d = state.data;
  overview.kpis(d, state.firstLoad);
  $("risk").replaceChildren(riskMatrix(d.paths, state.selected));
  aiPanel();
  overview.badge(d.summary.findings);
  overview.alerts((d.summary.by_severity || {}).critical || 0);
  drawPaths();
  drawMap();
  drawFix();
  status();
}

// aiPanel: the overview's "AI summary" (its button in the page's language;
// a summary already written stays).
function aiPanel() {
  shown($("ai-panel"), true);
  $("ai-summary-slot").replaceChildren(ai.button("summary", "", $("ai-summary-out")));
}

function drawPaths() {
  overview.paths(state.data.paths, state.selected, state.query, select);
}

function drawMap() {
  shown($("show-top"), Boolean(state.selected));
  if (!state.graph) {
    empty($("map"), t("noPaths"));
    return;
  }
  const order = state.data.paths.map((p) => p.fingerprint);
  draw($("map"), state.graph, state.selected, order, select);
}

function drawFix() {
  const d = state.data;
  const fp = state.selected || (d.paths[0] && d.paths[0].fingerprint);
  const p = d.paths.find((x) => x.fingerprint === fp);
  const f = d.fixes.find((x) => x.fingerprint === fp);
  overview.fix(p, f, d.fixes);
}

// select picks a path (its fingerprint), or none ("All top paths"): the
// map draws the most severe paths, the selected one over them.
async function select(fp) {
  state.selected = fp;
  drawPaths();
  drawFix();
  try {
    await loadGraph(false);
    drawMap();
  } catch (e) {
    fail(e);
  }
}

// status writes the header's status line and the side's sources.
function status() {
  const dot = $("status-dot");
  const text = $("status-text");
  const src = scanSources(scan.scanID());
  const running = scan.running();
  dot.className = "status-dot";
  if (running && scan.paused()) {
    dot.classList.add("paused");
    text.textContent = t("statusPaused");
  } else if (running) {
    dot.classList.add("running");
    text.textContent = t("statusRunning", { sources: summary(src) });
  } else if (state.status && state.status.scan) {
    dot.classList.add("loaded");
    text.textContent = t("statusLoaded", { n: state.status.scan.findings });
  } else if (state.status) {
    text.textContent = t("statusNone");
  }
  sources(src, running);
  const btn = $("new-scan");
  btn.disabled = !(state.status && state.status.live_scans) || running;
  $("new-scan-icon").replaceChildren(icon("scan", 15, running ? "spinning" : ""));
}

// scanSources: the names this tab chose for scan id (kept when it started
// it), or null.
function scanSources(id) {
  if (!id) {
    return null;
  }
  try {
    return JSON.parse(sessionStorage.getItem("darb-scan-sources-" + id) || "null");
  } catch {
    return null;
  }
}

function summary(src) {
  if (!src) {
    return "AWS · Kubernetes";
  }
  const parts = [];
  if (src.local) {
    parts.push(t("nsTabLocal"));
  }
  if (src.aws_profile || src.aws_keys) {
    parts.push("AWS");
  }
  if (src.k8s_contexts.length) {
    parts.push("Kubernetes");
  }
  return parts.join(" · ");
}

function sources(src, running) {
  const box = $("sources");
  if (!src) {
    box.replaceChildren(el("p", { cls: "source-none", text: t("noSource") }));
    return;
  }
  const rows = [];
  if (src.local) {
    rows.push(sourceRow("findings", t("nsTabLocal"), [...src.local.terraform, ...src.local.k8s, ...src.local.plans, ...src.local.snapshots].join(" · "), running));
  }
  if (src.aws_profile || src.aws_keys) {
    const sub = [src.aws_profile || t("kAWSKeys"), ...src.regions].join(" · ");
    rows.push(sourceRow("cloud", "AWS", sub, running));
  }
  for (const c of src.k8s_contexts) {
    rows.push(sourceRow("cube", "Kubernetes", c, running));
  }
  box.replaceChildren(...rows);
}

function sourceRow(ic, name, sub, running) {
  return el(
    "div",
    { cls: "source" },
    el("span", { cls: "chip-icon" }, icon(ic, 16)),
    el(
      "span",
      { cls: "source-text" },
      el("span", { cls: "source-name", text: name }),
      ltr(sub, "source-sub trunc"),
    ),
    el("span", { cls: "live-dot" + (running ? "" : " still") }, el("span", { cls: "ring" }), el("span")),
  );
}

function wire() {
  $("lang-en").addEventListener("click", () => setLang("en"));
  $("lang-ar").addEventListener("click", () => setLang("ar"));
  $("theme-dark").addEventListener("click", () => setTheme("dark"));
  $("theme-light").addEventListener("click", () => setTheme("light"));
  $("search").addEventListener("input", (e) => {
    state.query = e.target.value;
    if (state.data) {
      drawPaths();
    }
  });
  $("alerts").addEventListener("click", () => {
    const p = state.data && state.data.paths.find((x) => x.severity === "critical");
    if (p) {
      select(p.fingerprint);
      $("paths").scrollIntoView({ block: "nearest" });
    }
  });
  $("show-top").addEventListener("click", () => select(""));
  $("apply").addEventListener("click", () => exporter.open($("apply").dataset.fp));
  window.addEventListener("resize", () => fit($("map")));
  window.addEventListener("hashchange", () => {
    window.scrollTo(0, 0);
    drawView();
  });
  $("new-scan").addEventListener("click", () => {
    location.hash = "#/scan";
  });
  onChange(() => {
    scan.render();
    if (state.data) {
      overview.kpis(state.data, false);
      $("risk").replaceChildren(riskMatrix(state.data.paths, state.selected));
      aiPanel();
      drawPaths();
      drawMap();
      drawFix();
      status();
    } else if (state.status) {
      draw0();
    }
    if (route().view !== "overview") {
      drawView();
    }
  });
  scan.init({
    changed: status,
    // A scan that ends opens the summary first (10.2.1).
    done: () =>
      load()
        .then(() => {
          if (state.status && state.status.scan) {
            location.hash = "#/summary";
          }
        })
        .catch(fail),
  });
}

// started follows a scan the New scan page started: the overview shows
// its progress, as it did when the dialog started it.
function started(id, req) {
  sessionStorage.setItem("darb-scan-start-" + id, String(Date.now()));
  sessionStorage.setItem("darb-scan-sources-" + id, JSON.stringify(req));
  location.hash = "#/";
  scan.follow(id);
}

async function main() {
  placeIcons();
  wire();
  apply();
  const m = /^#token=([A-Za-z0-9_-]+)$/.exec(location.hash);
  if (m) {
    history.replaceState(null, "", location.pathname); // the token leaves the address bar
    try {
      await exchange(m[1]);
    } catch (e) {
      fail(e);
      return;
    }
  }
  if (!hasSession()) {
    gone();
    return;
  }
  try {
    // The rules' titles in both languages, from the catalog; without them
    // each rule keeps the report's title.
    setRules((await get("/api/v1/rules")).rules);
  } catch {
    // the report's titles stand
  }
  try {
    await load();
    const ls = state.status.live_scan;
    if (ls) {
      scan.follow(ls.id);
    }
  } catch (e) {
    fail(e);
  }
}

main();
