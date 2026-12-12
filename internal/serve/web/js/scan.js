// The live scan section, fed by the scan's server-sent events only:
// the radar's blips, the service cards, the progress bar and the activity
// log. "Pause" pauses this view (the scan goes on; the events wait and are
// shown on resume); "Cancel" cancels the scan.

import "./strings10.js";
import { APIError, post, stream } from "./api.js";
import { $, chain, el, free, icon, ltr, maskAccounts, setVars, shown } from "./dom.js";
import { t, tx } from "./i18n.js";
import { pathName } from "./overview.js";

const SERVICES = {
  iam: ["IAM", "users"],
  s3: ["S3", "bucket"],
  kms: ["KMS", "access"],
  eks: ["EKS", "cube"],
  secretsmanager: ["Secrets Manager", "lock"],
  ssm: ["SSM", "server"],
  kubernetes: ["Kubernetes", "cube"],
};
// Where the radar draws its blips (the newest nine events that found
// something: a service done, a path found).
const BLIPS = [[46, 60], [160, 48], [150, 150], [62, 158], [118, 28], [186, 112], [30, 110], [96, 182], [176, 168]];
const SHOWN_LOG = 6;

const view = {
  id: "",
  state: "idle", // idle, running, done, failed, cancelled
  paused: false,
  queue: [],
  phase: "",
  progress: { calls: 0, failed: 0, services: 0, services_done: 0 },
  services: new Map(),
  current: "",
  log: [],
  blips: [],
  paths: 0,
  start: 0,
  cancelling: false,
  available: false,
};
let hooks = { changed() {}, done() {} };
let abort = null;
let timer = 0;

// init wires the buttons; changed() runs when the scan's state changes,
// done() when a scan's report is loaded.
export function init(h) {
  hooks = h;
  $("pause").addEventListener("click", togglePause);
  $("cancel").addEventListener("click", cancel);
  render();
}

export function running() {
  return view.state === "running";
}

export function paused() {
  return view.paused;
}

export function scanID() {
  return view.id;
}

// setAvailable: whether this server can run live scans.
export function setAvailable(yes) {
  view.available = yes;
  render();
}

// follow reads scan id's events from their start: a running scan, or the
// last one (its result). A stream that ends early (a dropped reader) is
// read again: it replays from the start.
export async function follow(id) {
  if (abort) {
    abort.abort();
  }
  abort = new AbortController();
  const signal = abort.signal;
  for (let attempt = 0; attempt < 5 && !signal.aborted; attempt++) {
    reset(id);
    try {
      const last = await stream(id, onEvent, signal);
      if (last === "done" || last === "error" || last === "collected") {
        return;
      }
    } catch (e) {
      if (signal.aborted || (e instanceof APIError && e.status === 404)) {
        reset("");
        render();
        return;
      }
    }
    await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
  }
}

function reset(id) {
  Object.assign(view, {
    id,
    state: id ? "running" : "idle",
    paused: false,
    queue: [],
    phase: "",
    progress: { calls: 0, failed: 0, services: 0, services_done: 0 },
    services: new Map(),
    current: "",
    log: [],
    blips: [],
    paths: 0,
    cancelling: false,
  });
  const s = Number(sessionStorage.getItem("darb-scan-start-" + id));
  view.start = s > 0 ? s : 0;
  render();
  hooks.changed();
}

function onEvent(type, data) {
  if (view.paused) {
    view.queue.push([type, data]);
    return;
  }
  apply(type, data);
  render();
}

// apply records one event in the view.
function apply(type, data) {
  switch (type) {
    case "phase":
      view.phase = data.phase;
      break;
    case "progress":
      view.progress = data;
      break;
    case "service_started": {
      const key = [data.source, data.service, data.region].join("|");
      view.services.set(key, { ...data, state: "running" });
      view.current = key;
      break;
    }
    case "service_done": {
      const key = [data.source, data.service, data.region].join("|");
      view.services.set(key, { ...data, state: data.cancelled ? "cancelled" : data.failed ? "gaps" : "done" });
      if (view.current === key) {
        view.current = runningService();
      }
      blip(false);
      break;
    }
    case "log":
      addLog(data.level, "log_" + data.code, {
        where: data.service ? where(data) : "",
        api: data.api || "",
        detail: data.detail || "",
        n: data.count || 0,
        kept: data.kept || 0,
      });
      break;
    case "path_found":
      view.paths++;
      addLog("crit", "logPath", { path: pathName(data.entry, data.jewel) });
      blip(true);
      break;
    case "done":
      view.state = "done";
      view.phase = "done";
      view.paths = data.paths;
      addLog("ok", "logComplete", { n: data.paths });
      finish(true);
      break;
    case "collected":
      // collect-snapshot from the page (10.1.3): a snapshot in --out, no report.
      view.state = "done";
      view.phase = "done";
      addLog("ok", "logCollected", { dir: data.dir, calls: data.calls, failed: data.failed });
      finish(false);
      break;
    case "error":
      // The scan_cancelled or scan_failed log line (with the error) came just before.
      view.state = data.cancelled ? "cancelled" : "failed";
      if (data.cancelled) {
        // A service that never ended was cut short: cancelled, not done.
        for (const s of view.services.values()) {
          if (s.state === "running") {
            s.state = "cancelled";
          }
        }
      }
      view.current = "";
      finish(false);
      break;
  }
}

// runningService: the key of the last service started that has not ended
// ("" for none): the headline's service.
function runningService() {
  let last = "";
  for (const [key, s] of view.services) {
    if (s.state === "running") {
      last = key;
    }
  }
  return last;
}

function finish(ok) {
  view.cancelling = false;
  hooks.changed();
  if (ok) {
    hooks.done();
  }
}

function where(d) {
  const name = (SERVICES[d.service] || [d.service])[0];
  return d.region ? name + " (" + d.region + ")" : name;
}

// addLog keeps a line: its text key and values, said again in the
// language chosen (a log event's code: log_<code>). path is a path's names.
function addLog(level, key, vars) {
  const lvl = ["ok", "warn", "crit"].includes(level) ? level : "warn";
  const at = view.start ? Date.now() - view.start : -1;
  view.log.push({ level: lvl, key, vars, at });
  if (view.log.length > 200) {
    view.log.shift();
  }
}

function blip(bad) {
  view.blips.push(bad);
  if (view.blips.length > BLIPS.length) {
    view.blips.shift();
  }
}

function togglePause() {
  view.paused = !view.paused;
  if (!view.paused) {
    const q = view.queue;
    view.queue = [];
    for (const [type, data] of q) {
      apply(type, data);
    }
  }
  render();
  hooks.changed();
}

async function cancel() {
  if (!view.id || view.state !== "running") {
    return;
  }
  view.cancelling = true;
  render();
  try {
    await post("/api/v1/scans/" + encodeURIComponent(view.id) + "/cancel");
  } catch {
    view.cancelling = false;
    render();
  }
}

// pct: how far the scan is, by its phases; while collecting, by the
// services done out of those started.
function pct() {
  const p = view.progress;
  switch (view.phase) {
    case "connect":
      return 4;
    case "collect":
      return 8 + Math.round((72 * p.services_done) / Math.max(1, p.services));
    case "analyze":
      return 85;
    case "report":
      return 95;
    case "done":
      return 100;
  }
  return 0;
}

function clock(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  return String(Math.floor(s / 60)).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0");
}

// render draws the section from the view. It runs on each event, on the
// clock's tick and when the language changes.
export function render() {
  const live = $("live");
  const run = view.state === "running";
  live.classList.toggle("running", run);
  live.classList.toggle("paused", view.paused);
  head(run);
  shown($("pause"), run);
  shown($("cancel"), run);
  $("cancel").disabled = view.cancelling;
  $("pause-icon").replaceChildren(icon(view.paused ? "play" : "pause", 13));
  $("pause-label").textContent = view.paused ? t("resume") : t("pause");
  const started = view.state !== "idle";
  shown($("progress"), started);
  $("progress-text").textContent = t("calls", { n: view.progress.calls, failed: view.progress.failed });
  const p = pct();
  $("progress-pct").textContent = maskAccounts(p + "%");
  setVars($("bar-fill"), { "--pct": p + "%" });
  $("services").replaceChildren(...[...view.services.values()].map(serviceCard));
  drawLog();
  drawBlips();
  tick(run);
}

function head(run) {
  const tag = $("scan-tag");
  let tagText = t("readyTag");
  let tagCls = "";
  let headline = t("idle");
  if (view.paused) {
    tagText = t("pausedTag");
    tagCls = "paused-tag";
    headline = t("viewPaused");
  } else if (run) {
    tagText = t("live");
    tagCls = "live-tag";
    const cur = view.services.get(view.current);
    const svc = cur && cur.state === "running" ? SERVICES[cur.service] : null;
    headline = view.phase === "collect" && svc ? t("scanning") + " " + svc[0] + "…" : t("phase_" + (view.phase || "connect")) + "…";
  } else if (view.state === "done") {
    tagText = t("done");
    tagCls = "done-tag";
    headline = t("complete", { n: view.paths });
  } else if (view.state === "failed") {
    tagText = t("failedTag");
    tagCls = "failed-tag";
    headline = t("failed");
  } else if (view.state === "cancelled") {
    tagText = t("cancelledTag");
    tagCls = "cancelled-tag";
    headline = t("cancelled");
  }
  tag.className = "tag " + tagCls;
  $("scan-tag-text").textContent = maskAccounts(tagText);
  $("scan-headline").textContent = maskAccounts(headline);
  const idle = view.state === "idle";
  shown($("scan-hint"), idle);
  $("scan-hint").textContent = view.available ? t("idleHint") : t("idleHintOff");
  if (view.cancelling) {
    $("scan-headline").textContent = t("cancelling");
  }
}

function serviceCard(s) {
  const [name, ic] = SERVICES[s.service] || [s.service, "findings"];
  const [state, stIcon] = {
    running: [t("scanningNow"), "spinner"],
    gaps: [t("svcGaps"), "warn"],
    cancelled: [t("svcCancelled"), "stop"],
  }[s.state] || [t("svcDone"), "check"];
  return el(
    "div",
    { cls: "service " + s.state, attrs: { title: where(s) } },
    el("span", { cls: "chip-icon" }, icon(ic, 16)),
    el(
      "span",
      { cls: "service-text" },
      ltr(name, "service-name"),
      s.region ? ltr(s.region, "service-region mono trunc") : null,
      el("span", { cls: "service-state" }, icon(stIcon, 11), state),
    ),
  );
}

function drawLog() {
  const lines = view.log.slice(-SHOWN_LOG).reverse();
  shown($("log-empty"), lines.length === 0);
  $("log").replaceChildren(
    ...lines.map((l, i) =>
      el(
        "li",
        { cls: "logline " + l.level, vars: { "--op": String(1 - i * 0.12) } },
        l.at >= 0 ? el("time", { text: clock(l.at) }) : null,
        icon(l.level === "ok" ? "check" : "warn", 13),
        el("span", { cls: "text" }, say(l)),
      ),
    ),
  );
}

// say: a log line's text, as parts. The names in it (a service and its
// region, an API, a path) stay left to right in Arabic too; the free text
// (an SDK error, the engine's words) is never inside the sentence: it is a
// left-to-right block of its own after it. A code this page does not know
// is shown as it came.
function say(l) {
  const detail = l.vars.detail ? free(l.vars.detail) : null;
  if (t(l.key) === l.key) {
    return [ltr(l.key.replace(/^log_/, "")), detail];
  }
  const v = { ...l.vars };
  delete v.detail;
  for (const k of ["where", "api"]) {
    if (v[k]) {
      v[k] = ltr(v[k]);
    }
  }
  if (v.path) {
    v.path = chain(v.path);
  }
  return [...tx(l.key, v), detail];
}

function drawBlips() {
  $("blips").replaceChildren(
    ...view.blips.map((bad, i) =>
      el(
        "span",
        {
          cls: "blip" + (bad ? " bad" : ""),
          vars: { "--x": BLIPS[i][0] + "px", "--y": BLIPS[i][1] + "px", "--delay": (i * 0.35).toFixed(2) + "s" },
        },
        el("span", { cls: "ring" }),
        el("span"),
      ),
    ),
  );
}

// tick runs the elapsed clock while a scan this tab started runs.
function tick(run) {
  const show = view.start > 0 && view.state !== "idle";
  $("elapsed").textContent = maskAccounts(show ? clock((run ? Date.now() : lastAt()) - view.start) : "");
  if (run && view.start && !timer) {
    timer = setInterval(() => {
      if (!view.paused) {
        $("elapsed").textContent = maskAccounts(clock(Date.now() - view.start));
      }
    }, 1000);
  } else if (!run && timer) {
    clearInterval(timer);
    timer = 0;
  }
}

function lastAt() {
  const l = view.log[view.log.length - 1];
  return view.start + (l && l.at >= 0 ? l.at : 0);
}
