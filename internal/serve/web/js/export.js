// The "Preview & export fix" dialog (PR 8.6c): POST
// /api/v1/fixes/{fp}/export/preview shows what an export does (the steps
// with commands, those by hand) and every file whole; POST
// /api/v1/exports writes the preview, once, into a new directory of
// darb serve --out. The page names no path; darb runs nothing.

import { APIError, post } from "./api.js";
import { el, free, icon, ltr } from "./dom.js";
import { num, t, tx } from "./i18n.js";

let exportDir = null; // GET /api/v1/status's export_dir: null when --out is not set

export function setExportDir(dir) {
  exportDir = dir || null;
}

// configure makes btn the export button of path finding fp: disabled,
// with why, when exports are off or the finding has no fix.
export function configure(btn, fp, hasFix) {
  btn.dataset.fp = fp || "";
  if (!exportDir) {
    btn.disabled = true;
    btn.title = t("exportOff");
  } else if (!fp || !hasFix) {
    btn.disabled = true;
    btn.title = t("exportNoFix");
  } else {
    btn.disabled = false;
    btn.title = t("exportHint", { dir: exportDir });
  }
}

// button: a new export button for fp.
export function button(fp, hasFix) {
  const b = el("button", { cls: "primary pressable", attrs: { type: "button" } }, icon("eye", 15), t("exportFix"));
  configure(b, fp, hasFix);
  b.addEventListener("click", () => open(b.dataset.fp));
  return b;
}

// when: a time of the data, as the server gave it (UTC), or "unknown".
function when(at) {
  return at ? at.replace("T", " ").replace("Z", " UTC") : t("exportUnknownTime");
}

// open shows the dialog for fix 0 (the cheapest) of finding fp.
export function open(fp) {
  if (!fp || !exportDir) {
    return;
  }
  const body = el("div", { cls: "export-body" });
  const error = el("div", { cls: "error", attrs: { role: "alert" } });
  const close = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("exportClose") });
  const write = el("button", { cls: "primary pressable", attrs: { type: "button", disabled: true } }, icon("lock", 15), t("exportWrite"));
  const foot = el("div", { cls: "actions" }, close, write);
  const dialog = el(
    "dialog",
    { cls: "export", attrs: { "aria-label": t("exportTitle") } },
    el("div", { cls: "export-head" }, el("h2", { text: t("exportTitle") }), el("p", { cls: "hint", text: t("exportNothingRuns") })),
    body,
    error,
    foot,
  );
  document.body.append(dialog);
  close.addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => dialog.remove());
  const state = { revokeTicked: false };
  const load = async (allowRevoke) => {
    error.replaceChildren();
    write.disabled = true;
    body.replaceChildren(el("p", { cls: "hint", text: t("exportLoading") }));
    try {
      const p = await post("/api/v1/fixes/" + encodeURIComponent(fp) + "/export/preview", { fix: 0, allow_revoke: allowRevoke });
      show(p);
    } catch (e) {
      body.replaceChildren();
      error.replaceChildren(free(e.message));
    }
  };
  const show = (p) => {
    const kids = [source(p)];
    if (p.model_only) {
      kids.push(warn(t("exportModelOnly")));
    }
    if (p.revokes) {
      kids.push(warn(t("exportRevokes")));
    }
    kids.push(steps(p));
    const revoke = tick(t("exportAckRevoke"), state.revokeTicked);
    // Nothing to write before the files are built.
    write.hidden = p.needs_revoke;
    if (p.needs_revoke) {
      // No files until the revoke is confirmed: then they are built with it.
      const again = el("button", { cls: "ghost pressable", attrs: { type: "button", disabled: !state.revokeTicked }, text: t("exportShowFiles") });
      revoke.input.addEventListener("change", () => {
        state.revokeTicked = revoke.input.checked;
        again.disabled = !revoke.input.checked;
      });
      again.addEventListener("click", () => load(true));
      kids.push(el("div", { cls: "export-acks" }, revoke.label, again));
      body.replaceChildren(...kids);
      return;
    }
    kids.push(el("h3", { cls: "export-sub", text: t("exportFiles", { n: num(p.files.length) }) }));
    kids.push(...p.files.map(file));
    const acks = [tick(null, false, tx("exportAckData", { time: ltr(when(p.source.collected_at), "mono") }))];
    if (p.model_only) {
      acks.push(tick(t("exportAckModelOnly"), false));
    }
    if (p.revokes) {
      acks.push(revoke);
    }
    const sync = () => {
      write.disabled = !acks.every((a) => a.input.checked);
    };
    for (const a of acks) {
      a.input.addEventListener("change", sync);
    }
    kids.push(
      el(
        "div",
        { cls: "export-acks" },
        ...acks.map((a) => a.label),
        el("p", { cls: "hint" }, ...tx("exportWhere", { dir: ltr(p.out_dir, "mono") })),
        el("p", { cls: "hint" }, ...tx("exportExpires", { time: ltr(when(p.expires_at), "mono") })),
      ),
    );
    body.replaceChildren(...kids);
    sync();
    write.onclick = async () => {
      write.disabled = true;
      error.replaceChildren();
      const req = {
        hash: p.hash,
        ack_data: acks[0].input.checked,
        ack_model_only: p.model_only && acks[1].input.checked,
        ack_revoke: p.revokes && acks[acks.length - 1].input.checked,
      };
      try {
        const w = await post("/api/v1/exports", req);
        done(w);
      } catch (e) {
        if (e instanceof APIError && e.status === 404) {
          const again = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("exportAgain") });
          again.addEventListener("click", () => load(p.revokes));
          error.replaceChildren(el("p", { text: t("exportExpired") }), again);
          return;
        }
        error.replaceChildren(free(e.message));
        sync();
      }
    };
  };
  const done = (w) => {
    write.hidden = true;
    body.replaceChildren(
      el("p", { cls: "export-done" }, icon("check", 16), t("exportDone")),
      ltr(w.dir, "mono export-dir"),
      el("ul", { cls: "export-list" }, ...w.files.map((f) => el("li", {}, ltr(f, "mono")))),
      el("p", { cls: "hint", text: t("exportRunHint") }),
    );
  };
  dialog.showModal();
  load(false);
}

// How the data's time is known (source.note.code), each a sentence of the
// page's own.
const NOTES = new Set(["collected_from_mtime", "live_scan_started", "collected_unknown"]);

// source: what the export is built on: a snapshot or a live scan, its
// label, when it was collected and how that is known. The server sends
// codes and names; the page words them (names kept left to right).
function source(p) {
  const s = p.source;
  const note = s.note && NOTES.has(s.note.code) ? s.note.code : "collected_unknown";
  return el(
    "div",
    { cls: "export-source" },
    el("span", { cls: "export-label", text: t("exportSrc_" + (s.label && s.label.code === "live_scan" ? "live_scan" : "snapshot")) }),
    el("p", {}, ...tx("exportCollected", { time: ltr(when(s.collected_at), "mono") })),
    el("p", {}, ...label(s.label || {})),
    el("p", { cls: "hint", text: t("exportNote_" + note) }),
    el("p", { cls: "hint", text: t("exportCheckBefore") }),
  );
}

// label: a snapshot's directory, or a live scan's profile, regions and
// contexts, as parts.
function label(l) {
  if (l.code !== "live_scan") {
    return tx("exportSrcDir", { dir: ltr(l.dir || "", "mono") });
  }
  const parts = [];
  const list = (xs) => ltr(xs.join(", "), "mono");
  if (l.profile) {
    parts.push(tx("exportSrcProfile", { name: ltr(l.profile, "mono") }));
    if (l.regions && l.regions.length) {
      parts.push(tx("exportSrcRegions", { list: list(l.regions) }));
    }
  }
  if (l.contexts && l.contexts.length) {
    parts.push(tx("exportSrcContexts", { list: list(l.contexts) }));
  }
  return parts.flatMap((x, i) => (i ? [t("exportSrcSep"), ...x] : x));
}

function warn(text) {
  return el("p", { cls: "export-warn" }, icon("warn", 15), text);
}

// The steps the server words as codes (step.code), and why a step has no
// command (step.why); the owner kinds of a policy.
const STEPS = new Set(["replace_inline_policy", "delete_inline_policy"]);
const WHYS = new Set(["not_verified_in_model", "not_verified_on_snapshot", "steps_not_written"]);
const KINDS = new Set(["role", "user", "group"]);

// step: one step in the page's words, its names left to right; a TODO is
// the engine's own words, a left-to-right block under the page's.
function step(s) {
  if (STEPS.has(s.code)) {
    const kind = KINDS.has(s.kind) ? t("exportKind_" + s.kind) : ltr(s.kind || "", "mono");
    const parts = [el("span", {}, ...tx("exportStep_" + s.code, {
      policy: ltr(s.policy || "", "mono"),
      kind,
      principal: ltr(s.principal || "", "mono"),
      account: ltr(s.account || "", "mono"),
    }))];
    if (WHYS.has(s.why)) {
      parts.push(el("span", { cls: "hint step-why", text: t("exportWhy_" + s.why) }));
    }
    return parts;
  }
  if (s.code === "todo") {
    return [el("span", { cls: "hint", text: t("exportStep_todo") }), free(s.text || "", "mono")];
  }
  // A code this page does not know: shown as it is.
  return [ltr(s.code || "", "mono")];
}

// steps: the steps aws.sh runs (with commands) apart from those plan.md
// leaves to you (by hand).
function steps(p) {
  const list = (items, kind) =>
    items.length
      ? el(
          "ol",
          { cls: "export-steps " + kind },
          ...items.map((s) =>
            el("li", {}, el("span", { cls: "step-tag " + kind, text: t(kind === "cmd" ? "exportTagCmd" : "exportTagManual") }), el("div", { cls: "step-body" }, ...step(s))),
          ),
        )
      : el("p", { cls: "hint", text: t("exportNone") });
  return el(
    "div",
    { cls: "export-plan" },
    el("h3", { cls: "export-sub" }, icon("check", 14), t("exportWithCommands", { n: num(p.commands.length) })),
    list(p.commands, "cmd"),
    el("h3", { cls: "export-sub" }, icon("wrench", 14), t("exportByHand", { n: num(p.manual.length) })),
    list(p.manual, "manual"),
  );
}

// file: one file, whole, left to right.
function file(f) {
  return el(
    "section",
    { cls: "export-file" },
    el("div", { cls: "export-file-head" }, ltr(f.path, "mono"), el("span", { cls: "hint", text: t("exportLines", { n: num(f.content.split("\n").length - 1) }) })),
    el("pre", { cls: "mono", attrs: { dir: "ltr", tabindex: 0 }, text: f.content }),
  );
}

// tick: a checkbox and its label (text, or parts from tx).
function tick(text, checked, parts) {
  const input = el("input", { attrs: { type: "checkbox", checked } });
  const label = el("label", { cls: "choice ack" }, input, el("span", {}, ...(parts || [text])));
  return { input, label };
}
