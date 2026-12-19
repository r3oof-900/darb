// Phase 10's pages: the summary after a scan (10.2), the rules, the
// environment check (darb doctor), the reports to download, the scan
// history with its comparison (10.1), and a fix's patch: reviewed, then
// copied into --out or applied as remediate --write applies it.

import "./strings10.js";
import { download, get, post } from "./api.js";
import { el, free, ltr } from "./dom.js";
import { currentLang, num, ruleTitle, t, tx } from "./i18n.js";
import { ask } from "./newscan.js";
import { verb } from "./overview.js";
import { NIST, SP800190 } from "./nist.js";
import { shortName } from "./pathmap.js";
import { badge, copyButton, gapText, pathTerms, problem, sentence, term } from "./simple.js";

function page(titleKey, subText, ...kids) {
  return el(
    "section",
    { cls: "panel page" },
    el("div", { cls: "panel-head" }, el("div", { cls: "title-text" }, el("h2", { text: t(titleKey) }), subText ? el("span", { cls: "sub", text: subText }) : null)),
    ...kids,
  );
}

// summary (10.2.1): one plain sentence, then what we found, the most
// dangerous, and what to do now (the three changes that close the most).
export async function summary(box, data) {
  if (!data) {
    box.replaceChildren(problem({ message: t("noReport"), body: { code: "no_report" } }));
    return;
  }
  const paths = data.paths || [];
  const changes = (data.fixSummary && data.fixSummary.changes) || 0;
  const posture = Math.max(0, (data.summary.findings || 0) - data.total);
  let line;
  if (!data.total) {
    line = el("p", { cls: "sum-line", text: t("sumNone") });
  } else {
    const more = changes === 1 ? t("sumChangesOne", { n: data.total }) : t("sumChanges", { n: changes });
    line = el("p", { cls: "sum-line", text: t("sumPaths", { n: data.total }) + (changes ? (currentLang() === "ar" ? "، " : ", ") + more : "") + "." });
  }
  const worst = paths.slice(0, 3);
  const found = el(
    "ul",
    { cls: "sum-list" },
    el("li", { text: t("foundPaths", { n: data.total }) }),
    el("li", { text: t("foundPosture", { n: posture }) }),
    el("li", {}, el("a", { attrs: { href: "#/findings?gaps" }, text: t("foundGaps", { n: data.gaps }) })),
  );
  const worstList = worst.length
    ? el(
        "ol",
        { cls: "sum-list" },
        worst.map((f) => el("li", {}, badge(f), el("a", { attrs: { href: "#/findings/" + encodeURIComponent(f.fingerprint) } }, ...sentence(f)))),
      )
    : el("p", { cls: "hint", text: t("nothingToDo") });
  const todo = actions(paths, data.fixes || []);
  box.replaceChildren(
    page(
      "sumTitle",
      "",
      line,
      data.total ? pathTerms() : null,
      posture ? el("p", { cls: "hint", text: t("sumPosture", { n: posture }) }) : null,
      el(
        "div",
        { cls: "sum-cards" },
        el("div", { cls: "sum-card" }, el("h3", { text: t("cardFound") }), found),
        el("div", { cls: "sum-card" }, el("h3", { text: t("cardWorst") }), worstList),
        el("div", { cls: "sum-card" }, el("h3", { text: t("cardDo") }), todo),
      ),
    ),
  );
}

// actor: the name a change is made on, from the edge it breaks: its source
// on the identity side, its target on the resource side (the policy's own
// text is English prose: never shown in the summary).
function actor(step) {
  const m = /^[A-Z_]+(?:\[[^\]]*\])?\s+(\S+)\s+->\s+(\S+)/.exec(step.edge || "");
  return m ? shortName(step.side === "resource" ? m[2] : m[1]) : "";
}

// actions: the three distinct first changes that close the most paths,
// each with a Fix button (the path's detail, where the fix is).
function actions(paths, fixes) {
  const by = new Map();
  for (const f of fixes) {
    const step = (f.fix || [])[0];
    if (!step) {
      continue;
    }
    const key = [step.edge || "", step.fix_kind || "", step.policy || ""].join("|");
    const a = by.get(key) || { step, fps: [] };
    a.fps.push(f.fingerprint);
    by.set(key, a);
  }
  const top = [...by.values()].sort((a, b) => b.fps.length - a.fps.length).slice(0, 3);
  if (!top.length) {
    return el("p", { cls: "hint", text: t("nothingToDo") });
  }
  return el(
    "ol",
    { cls: "sum-list" },
    top.map((a) => {
      const f = paths.find((p) => p.fingerprint === a.fps[0]);
      const go = el("a", { cls: "primary pressable small", attrs: { href: "#/findings/" + encodeURIComponent(a.fps[0]) }, text: t("fixIt") });
      const on = actor(a.step);
      return el("li", {}, el("span", { text: verb(a.step.fix_kind) + (on ? " · " : "") }), on ? ltr(on, "mono") : null, f && !on ? el("span", { text: f.title }) : null, " ", el("span", { cls: "hint", text: t("histPaths", { n: a.fps.length }) }), " ", go);
    }),
  );
}

// rules: the catalog.
export async function rules(box) {
  const r = await get("/api/v1/rules");
  const rows = r.rules.map((x) =>
    el(
      "tr",
      {},
      el("td", { cls: "mono", attrs: { dir: "ltr" }, text: x.id }),
      el("td", {}, el("strong", { text: ruleTitle(x.id, x.title) }), el("p", { cls: "hint", text: currentLang() === "ar" ? x.rationale_ar || x.rationale : x.rationale })),
      el("td", { text: x.kind === "path" ? t("kindPath") : t("kindPosture") }),
      el("td", { text: x.base ? t("sevWord_" + baseWord(x.base)) : t("rulesComputed") }),
      el("td", { cls: "mono", attrs: { dir: "ltr" }, text: x.attack_techniques.join(", ") }),
      el("td", {}, el("span", { cls: "mono", attrs: { dir: "ltr" }, text: (NIST[x.id] || []).join(", ") || "—" }), NIST[x.id] ? el("span", { cls: "tag nist-tag", text: t("nistNote") }) : null),
      el("td", { cls: "mono", attrs: { dir: "ltr" }, text: (SP800190[x.id] || []).join(", ") || "—" }),
      el("td", { cls: "mono", attrs: { dir: "ltr" }, text: x.version }),
    ),
  );
  box.replaceChildren(
    page(
      "rulesTitle",
      t("rulesSub", { v: r.catalog }),
      el(
        "div",
        { cls: "table-scroll" },
        el(
          "table",
          { cls: "table" },
          el("thead", {}, el("tr", {}, ["ID", t("rulesTitle"), t("kindPath") + " / " + t("kindPosture"), t("rulesSeverity"), t("rulesTechniques"), t("nistHead") + " · " + t("nistNote"), t("sp190Head"), t("rulesVersion")].map((h) => el("th", { text: h })))),
          el("tbody", {}, rows),
        ),
      ),
      el("p", { cls: "hint", text: t("nistHint") }),
    ),
  );
}

// baseWord: a posture rule's base severity (SCORING.md §2) as a word.
function baseWord(b) {
  // The bands of scoring.Severity (SCORING.md): a base is a score out of 1000.
  return b >= 700 ? "critical" : b >= 450 ? "high" : b >= 250 ? "medium" : b >= 100 ? "low" : "info";
}

// doctor: darb doctor, and the probes of a listed profile or context.
export async function doctor(box, probe = {}) {
  const q = new URLSearchParams();
  if (probe.aws) {
    q.set("probe_aws", probe.aws);
  }
  if (probe.k8s) {
    q.set("probe_k8s", probe.k8s);
  }
  const [d, src] = await Promise.all([get("/api/v1/doctor" + (q.size ? "?" + q : "")), get("/api/v1/sources").catch(() => null)]);
  const rows = d.checks.map((c) =>
    el("tr", {}, el("td", {}, el("span", { cls: "tag st-" + c.status, text: t("st_" + c.status) })), el("td", { text: c.name }), el("td", {}, free(c.detail))),
  );
  const llm = d.llm.ready
    ? tx("docLLMReady", { provider: ltr(d.llm.provider, "mono"), host: ltr(d.llm.host, "mono"), model: ltr(d.llm.model, "mono") })
    : tx("docLLMNot", { why: d.llm.why ? t("llmCode_" + d.llm.why) : "" });
  const sel = (names) => el("select", {}, el("option", { attrs: { value: "" }, text: "—" }), (names || []).map((n) => el("option", { attrs: { value: n }, text: n })));
  const awsSel = sel(src && src.aws_profiles);
  const k8sSel = sel(src && src.k8s_contexts);
  const run = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("docRun") });
  run.addEventListener("click", () => doctor(box, { aws: awsSel.value, k8s: k8sSel.value }).catch((e) => box.replaceChildren(problem(e))));
  box.replaceChildren(
    page(
      "docTitle",
      t("docSub"),
      el("div", { cls: "table-scroll" }, el("table", { cls: "table" }, el("tbody", {}, rows))),
      el(
        "dl",
        { cls: "facts-list" },
        el("dt", { text: t("docLLM") }),
        el("dd", {}, ...llm),
        el("dt", { text: t("docKeys") }),
        el("dd", { text: d.aws_keys ? t("yes") : t("no") }),
        el("dt", { text: t("docAllowed") }),
        el("dd", { text: num(d.allowed_dirs) }),
        el("dt", { text: t("docExports") }),
        el("dd", { text: d.exports ? t("yes") : t("no") }),
      ),
      el("div", { cls: "probe" }, el("label", { cls: "field" }, el("span", { text: t("docProbeAWS") }), awsSel), el("label", { cls: "field" }, el("span", { text: t("docProbeK8s") }), k8sSel), run),
      el("p", { cls: "hint" }, term("IRSA", "gIRSA"), " · ", term("KMS", "gKMS"), " · ", term("RBAC", "gRBAC"), " · ", term("IMDS", "gIMDS"), " · ", term(t("termPath"), "gPath"), " · ", term(t("termCut"), "gCut")),
    ),
  );
}

// reports: each format, downloaded through api.js (the session header) and
// saved from a blob: the browser connects to this server only.
export async function reports(box, loaded) {
  if (!loaded) {
    box.replaceChildren(problem({ message: t("repNone"), body: { code: "no_report" } }));
    return;
  }
  const lang = el("select", { attrs: { "aria-label": t("repLang") } }, el("option", { attrs: { value: "en" }, text: "English" }), el("option", { attrs: { value: "ar" }, text: "العربية" }));
  lang.value = currentLang();
  const row = (fmt, key) => {
    const b = el("button", { cls: "ghost pressable small", attrs: { type: "button" }, text: t("repDownload") });
    b.addEventListener("click", () => save(fmt, fmt === "html" || fmt === "markdown" ? lang.value : "", b));
    return el("li", { cls: "report-row" }, el("span", { text: t(key) }), b);
  };
  box.replaceChildren(
    page(
      "repTitle",
      t("repSub"),
      el("label", { cls: "field" }, el("span", { text: t("repLang") }), lang),
      el("ul", { cls: "report-list" }, row("html", "repHTML"), row("markdown", "repMD"), row("json", "repJSON"), row("sarif", "repSARIF"), row("junit", "repJUnit"), row("dot", "repDOT"), row("graph", "repGraph")),
      el("div", { attrs: { id: "rep-error" } }),
    ),
  );
}

// graphBlock: the whole access graph to download (darb graph), for the
// result page.
export function graphBlock() {
  const err = el("div");
  const b = (format, key) => {
    const btn = el("button", { cls: "ghost pressable small", attrs: { type: "button" }, text: t(key) });
    btn.addEventListener("click", () => save(format, "", btn, err));
    return btn;
  };
  return el("section", { cls: "panel aside-block" }, el("h2", { cls: "section-title", text: t("graphBlock") }), el("p", { cls: "hint", text: t("graphHint") }), b("dot", "repDOT"), b("graph", "repGraph"), err);
}

async function save(format, lang, btn, errBox) {
  btn.disabled = true;
  try {
    const { blob, name } = await download("/api/v1/report?format=" + format + (lang ? "&lang=" + lang : ""));
    const url = URL.createObjectURL(blob);
    const a = el("a", { attrs: { href: url, download: name } });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e) {
    (errBox || document.getElementById("rep-error")).replaceChildren(problem(e));
  } finally {
    btn.disabled = false;
  }
}

// history: this server's scans, newest first; show one, compare it.
// labelText: a history label (the server's words, joined by "; ") in the
// page's language; names stay as they are.
function labelText(label) {
  if (!label) {
    return "—";
  }
  const words = [
    ["snapshot at start", "histLblStart"],
    ["local files", "histLblLocal"],
    ["AWS keys", "histLblKeys"],
    ["AWS profile ", "histLblProfile"],
    ["Kubernetes ", "histLblK8s"],
  ];
  return label
    .split("; ")
    .map((part) => {
      const w = words.find(([en]) => part === en || (en.endsWith(" ") && part.startsWith(en)));
      return w ? t(w[1]) + (w[0].endsWith(" ") ? " " + part.slice(w[0].length) : "") : part;
    })
    .join(currentLang() === "ar" ? "؛ " : "; ");
}

export async function history(box, reload) {
  const h = await get("/api/v1/history");
  const scans = [...h.scans].reverse();
  if (!scans.length) {
    box.replaceChildren(page("histTitle", t("histSub"), el("p", { cls: "hint", text: t("histEmpty") })));
    return;
  }
  const out = el("div", { cls: "compare" });
  const rows = scans.map((s, i) => {
    const show = el("button", { cls: "ghost pressable small", attrs: { type: "button", disabled: s.current }, text: s.current ? t("histShown") : t("histShow") });
    show.addEventListener("click", async () => {
      await post("/api/v1/history/" + encodeURIComponent(s.id) + "/select");
      await reload();
    });
    const cmp = el("button", { cls: "ghost pressable small", attrs: { type: "button", disabled: i === scans.length - 1 }, text: t("histCompare") });
    cmp.addEventListener("click", async () => {
      try {
        out.replaceChildren(compared(await get("/api/v1/history/" + encodeURIComponent(s.id) + "/compare")));
      } catch (e) {
        out.replaceChildren(problem(e));
      }
    });
    const sev = s.summary.by_severity || {};
    return el(
      "tr",
      {},
      el("td", { cls: "mono", attrs: { dir: "ltr" }, text: s.at.replace("T", " ").replace("Z", " UTC") }),
      el("td", { text: labelText(s.label) }),
      el("td", {}, ...["critical", "high", "medium", "low"].filter((k) => sev[k]).map((k) => el("span", { cls: "sev " + k, text: t("sevWord_" + k) + " " + num(sev[k]) }))),
      el("td", {}, show, " ", cmp),
    );
  });
  box.replaceChildren(page("histTitle", t("histSub"), el("div", { cls: "table-scroll" }, el("table", { cls: "table" }, el("tbody", {}, rows))), out));
}

function compared(c) {
  const list = (key, items, name) =>
    el("div", { cls: "sum-card" }, el("h3", { text: t(key) + " · " + num(items.length) }), items.length ? el("ul", { cls: "sum-list" }, items.map((f) => el("li", {}, name(f)))) : el("p", { cls: "hint", text: t("histNothing") }));
  const label = (f) => (f.kind === "path" && f.hops ? el("span", {}, ...sentence(f)) : el("span", { text: f.title || f.rule }));
  const gone = (r) => el("span", {}, ltr(r.rule, "mono"), " ", ltr([r.entry, r.jewel, r.resource].filter(Boolean).join(" → "), "mono"));
  return el("div", { cls: "sum-cards" }, list("histNew", c.new, label), list("histResolved", c.resolved, gone), list("histUnchanged", c.unchanged, label));
}

// patchButtons: a path finding's patch actions (10.1.4); exportDir says
// whether a copy can be written.
export function patchButtons(fp) {
  const copy = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("patchCopy") });
  const apply = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("patchApply") });
  copy.addEventListener("click", () => patchDialog(fp, "copy"));
  apply.addEventListener("click", () => patchDialog(fp, "apply"));
  return el("div", { cls: "patch-actions" }, copy, apply);
}

async function patchDialog(fp, how) {
  const base = "/api/v1/fixes/" + encodeURIComponent(fp) + "/patch";
  const body = el("div", { cls: "patch-body" }, el("p", { cls: "hint", text: "…" }));
  const close = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("close") });
  const d = el("dialog", { cls: "picker patch-dialog", attrs: { "aria-label": t("patchTitle") } }, el("h2", { text: t("patchTitle") }), body, el("div", { cls: "actions" }, close));
  document.body.append(d);
  close.addEventListener("click", () => d.close());
  d.addEventListener("close", () => d.remove());
  d.showModal();
  let p;
  try {
    p = await post(base);
  } catch (e) {
    body.replaceChildren(problem(e));
    return;
  }
  const check = el("input", { attrs: { type: "checkbox" } });
  const go = el("button", { cls: "primary pressable", attrs: { type: "button", disabled: true }, text: t("patchDo") });
  check.addEventListener("change", () => (go.disabled = !check.checked));
  const msg = el("div", { attrs: { role: "status" } });
  const blocked = how === "copy" ? (!p.can_copy ? t("patchNoOut") : "") : p.refused ? t("patchRefused", { why: p.refused }) : "";
  go.addEventListener("click", async () => {
    if (!(await ask(t(how === "copy" ? "patchConfirmCopy" : "patchConfirmApply") + "?"))) {
      return;
    }
    go.disabled = true;
    try {
      const r = await post(base + "/" + how, { hash: p.hash, confirm: true });
      msg.replaceChildren(el("p", {}, ...(how === "copy" ? tx("patchCopied", { dir: ltr(r.dir, "mono") }) : tx("patchWrote", { files: ltr(r.written.join(", "), "mono") }))));
    } catch (e) {
      msg.replaceChildren(problem(e));
    }
  });
  // Native replaceChildren writes null as the text "null": drop it.
  body.replaceChildren(
    ...[
    el("p", { cls: "hint", text: t("patchReview") }),
    el("pre", { cls: "diff mono", attrs: { dir: "ltr" } }, diffLines(p.diff)),
    blocked ? el("p", { cls: "info-line", text: blocked }) : el("label", { cls: "choice" }, check, t(how === "copy" ? "patchConfirmCopy" : "patchConfirmApply")),
    blocked ? null : go,
    msg,
    ].filter((x) => x !== null),
  );
}

// diffLines: a unified diff, each added and removed line marked.
function diffLines(diff) {
  return String(diff)
    .split("\n")
    .map((l) => el("span", { cls: l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : "", text: l + "\n" }));
}

// gapsPlain: the coverage gaps in plain words (10.2.5), each access
// denied with its missing policy to copy.
export function gapsPlain(gaps) {
  return el(
    "ul",
    { cls: "gap-list" },
    gaps.map((g) => {
      const x = gapText(g);
      return el("li", {}, el("p", {}, ...x.text), x.policy ? el("details", {}, el("summary", { text: t("gapCopy") }), el("pre", { cls: "mono", attrs: { dir: "ltr" }, text: x.policy }), copyButton(x.policy)) : null);
    }),
  );
}
