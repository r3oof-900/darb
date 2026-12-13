// The New scan page (Phase 10.1, #/scan): tabs for local files, a saved
// snapshot, live AWS (a profile, or keys typed by hand), live Kubernetes,
// and the options; any of them together in one scan, as darb scan
// combines its flags. Local paths are chosen in GET /api/v1/fs (names
// only, below an --allow-dir root); the server resolves and checks each.
// Keys go to POST /api/v1/aws/credentials and the fields are emptied at
// once: no key stays in this page.

import "./strings10.js";
import { APIError, del, get, post } from "./api.js";
import { el, free, ltr } from "./dom.js";
import { t, tx } from "./i18n.js";
import { problem } from "./simple.js";

export const HIDE = "darb-hide-below";

// choice: what the next scan reads (kept while the page is open, never a
// key).
const choice = {
  root: 0,
  terraform: [],
  k8s: [],
  plans: [],
  snapshots: [],
  config: "",
  baseline: "",
  aws: "off", // off, profile, keys
  profile: "",
  regions: [],
  roles: "",
  externalID: "",
  contexts: [],
  fixes: false,
};

let tab = "local";
let cwd = "";
let started = () => {};
let root = null;

// draw shows the page in box; go(id) follows a scan once it has started.
export async function draw(box, go) {
  root = box;
  started = go;
  await render();
}

async function render() {
  const [src, keys, status] = await Promise.all([
    get("/api/v1/sources").catch(() => null),
    get("/api/v1/aws/credentials").catch(() => ({ set: false })),
    get("/api/v1/status"),
  ]);
  if (!status.live_scans) {
    root.replaceChildren(el("p", { cls: "panel notice", text: t("nsOff") }));
    return;
  }
  const tabs = ["local", "snapshot", "aws", "k8s", "options"];
  const names = { local: "nsTabLocal", snapshot: "nsTabSnapshot", aws: "nsTabAWS", k8s: "nsTabK8s", options: "nsTabOptions" };
  const bar = el(
    "div",
    { cls: "tabs", attrs: { role: "tablist" } },
    tabs.map((k) => {
      const b = el("button", { cls: "tab", attrs: { type: "button", role: "tab", "aria-selected": String(tab === k) }, text: t(names[k]) });
      b.addEventListener("click", () => {
        tab = k;
        render().catch(showError);
      });
      return b;
    }),
  );
  const panel = el("div", { cls: "tab-panel", attrs: { role: "tabpanel" } });
  if (tab === "local" || tab === "snapshot") {
    await browser(panel, tab === "snapshot");
  } else if (tab === "aws") {
    aws(panel, src, keys, status);
  } else if (tab === "k8s") {
    k8s(panel, src);
  } else {
    options(panel);
  }
  const start = el("button", { cls: "primary pressable", attrs: { type: "button" }, text: t("nsStart") });
  start.addEventListener("click", () => startScan(start, keys));
  root.replaceChildren(
    el(
      "section",
      { cls: "panel new-scan" },
      el("div", { cls: "panel-head" }, el("div", { cls: "title-text" }, el("h2", { text: t("nsTitle") }), el("span", { cls: "sub", text: t("nsSub") }))),
      bar,
      panel,
    ),
    el(
      "section",
      { cls: "panel chosen" },
      el("h2", { text: t("nsChosen") }),
      chosen(keys),
      el("p", { cls: "hint", text: t("nsReadOnly") }),
      el("div", { cls: "actions" }, start),
      el("div", { attrs: { id: "ns-error" } }),
    ),
  );
}

function showError(e) {
  const box = document.getElementById("ns-error") || root;
  box.replaceChildren(problem(e));
}

// browser: the folders and files of the current folder, each with what it
// may be added as; snapshotOnly: folders, as snapshots.
async function browser(panel, snapshotOnly) {
  let fs;
  try {
    fs = await get("/api/v1/fs?root=" + choice.root + "&path=" + encodeURIComponent(cwd || "."));
  } catch (e) {
    if (e instanceof APIError && e.body && e.body.code === "fs_off") {
      panel.append(el("p", { cls: "hint", text: t("nsFsOff") }));
      return;
    }
    if (cwd) {
      cwd = "";
      return browser(panel, snapshotOnly);
    }
    panel.append(problem(e));
    return;
  }
  const rootSel = el(
    "select",
    { attrs: { "aria-label": t("nsRoot") } },
    fs.roots.map((r, i) => el("option", { attrs: { value: String(i) }, text: r })),
  );
  rootSel.value = String(choice.root);
  rootSel.addEventListener("change", () => {
    choice.root = Number(rootSel.value);
    clearLocal();
    cwd = "";
    render().catch(showError);
  });
  const up = el("button", { cls: "ghost pressable small", attrs: { type: "button", disabled: fs.path === "." ? "" : null }, text: t("nsUp") });
  up.addEventListener("click", () => {
    cwd = fs.path.includes("/") ? fs.path.slice(0, fs.path.lastIndexOf("/")) : "";
    render().catch(showError);
  });
  const here = fs.path === "." ? "" : fs.path;
  const rows = [];
  rows.push(entryRow({ name: "./", kind: "dir" }, here || ".", snapshotOnly, true));
  for (const e of fs.entries) {
    if (snapshotOnly && e.kind !== "dir") {
      continue;
    }
    rows.push(entryRow(e, here ? here + "/" + e.name : e.name, snapshotOnly, false));
  }
  // Native append writes null as the text "null": drop the absent parts.
  const parts = [
    el("div", { cls: "fs-head" }, el("label", { cls: "field-inline" }, t("nsRoot"), rootSel), up, el("span", { cls: "mono fs-path", attrs: { dir: "ltr" }, text: "/" + here })),
    snapshotOnly ? el("p", { cls: "hint", text: t("nsSnapHint") }) : null,
    rows.length > 1 ? el("ul", { cls: "fs-list" }, rows) : el("p", { cls: "hint", text: t("nsEmptyDir") }),
    fs.truncated ? el("p", { cls: "hint", text: t("nsTruncated") }) : null,
  ];
  panel.append(...parts.filter((x) => x !== null));
}

function clearLocal() {
  Object.assign(choice, { terraform: [], k8s: [], plans: [], snapshots: [], config: "", baseline: "" });
}

// entryRow: one folder or file and its "Add as" buttons.
function entryRow(e, p, snapshotOnly, self) {
  const adds = [];
  const add = (key, fn) => {
    const b = el("button", { cls: "ghost pressable small", attrs: { type: "button" }, text: t(key) });
    b.addEventListener("click", () => {
      fn();
      render().catch(showError);
    });
    adds.push(b);
  };
  const push = (list) => () => {
    if (!list.includes(p)) {
      list.push(p);
    }
  };
  if (e.kind === "dir") {
    if (!snapshotOnly) {
      add("nsAddTF", push(choice.terraform));
      add("nsAddK8s", push(choice.k8s));
    }
    add("nsAddSnap", push(choice.snapshots));
  } else if (e.kind === "json") {
    add("nsAddPlan", push(choice.plans));
    add("nsUseBaseline", () => (choice.baseline = p));
  } else if (e.kind === "yaml") {
    add("nsUseConfig", () => (choice.config = p));
  }
  let name = el("span", { cls: "mono", attrs: { dir: "ltr" }, text: e.name });
  if (e.kind === "dir" && !self) {
    name = el("button", { cls: "link-button mono", attrs: { type: "button", dir: "ltr" }, text: e.name + "/" });
    name.addEventListener("click", () => {
      cwd = p;
      render().catch(showError);
    });
  }
  return el("li", { cls: "fs-row" }, el("span", { cls: "fs-kind", text: e.kind }), name, el("span", { cls: "fs-adds" }, adds.length ? t("nsAddAs") : "", ...adds));
}

// aws: none, a profile of this machine, or keys typed by hand; regions,
// roles, and collect-snapshot.
function aws(panel, src, keys, status) {
  const radio = (v, key) => {
    const i = el("input", { attrs: { type: "radio", name: "aws-from", value: v } });
    i.checked = choice.aws === v;
    i.addEventListener("change", () => {
      choice.aws = v;
      render().catch(showError);
    });
    return el("label", { cls: "choice" }, i, t(key));
  };
  panel.append(el("fieldset", {}, el("legend", { text: t("nsAWSFrom") }), radio("off", "nsAWSOff"), radio("profile", "nsAWSProfileOpt"), radio("keys", "nsAWSKeysOpt")));
  if (choice.aws === "profile") {
    const profiles = (src && src.aws_profiles) || [];
    const sel = el(
      "select",
      { attrs: { "aria-label": t("nsProfile") } },
      el("option", { attrs: { value: "" }, text: "—" }),
      profiles.map((p) => el("option", { attrs: { value: p }, text: p })),
    );
    sel.value = choice.profile;
    sel.addEventListener("change", () => (choice.profile = sel.value));
    const regions = ((src && src.regions) || []).map((r) => box(r, choice.regions));
    panel.append(
      el("label", { cls: "field" }, el("span", { text: t("nsProfile") }), sel),
      el("fieldset", {}, el("legend", { text: t("nsRegions") }), ...regions, el("p", { cls: "hint", text: t("nsRegionsHint") })),
    );
  }
  if (choice.aws === "keys") {
    panel.append(keysForm(keys));
  }
  if (choice.aws !== "off") {
    const roles = el("textarea", { cls: "mono", attrs: { rows: "3", dir: "ltr", spellcheck: "false", "aria-label": t("nsRoles") } });
    roles.value = choice.roles;
    roles.addEventListener("input", () => (choice.roles = roles.value));
    const ext = el("input", { cls: "mono", attrs: { type: "text", dir: "ltr", autocomplete: "off", "aria-label": t("nsExternalID") } });
    ext.value = choice.externalID;
    ext.addEventListener("input", () => (choice.externalID = ext.value.trim()));
    panel.append(el("label", { cls: "field" }, el("span", { text: t("nsRoles") }), roles), el("label", { cls: "field" }, el("span", { text: t("nsExternalID") }), ext));
    panel.append(collect(status, keys));
  }
}

// box: a checkbox for one name of list.
function box(name, list) {
  const i = el("input", { attrs: { type: "checkbox", value: name } });
  i.checked = list.includes(name);
  i.addEventListener("change", () => {
    const at = list.indexOf(name);
    if (i.checked && at < 0) {
      list.push(name);
    } else if (!i.checked && at >= 0) {
      list.splice(at, 1);
    }
  });
  return el("label", { cls: "choice" }, i, ltr(name, "mono"));
}

// keysForm: the keys' state (never a key), or the fields to type them.
// The fields are emptied as soon as they are sent.
function keysForm(keys) {
  if (keys.set) {
    const forget = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("nsKeysForget") });
    forget.addEventListener("click", async () => {
      await del("/api/v1/aws/credentials");
      render().catch(showError);
    });
    return el(
      "div",
      { cls: "keys-set" },
      el("p", {}, ...tx("nsKeysSet", { last4: ltr(keys.key_id_last4, "mono"), account: ltr(keys.account, "mono") })),
      el("p", {}, ...tx("nsKeysARN", { arn: ltr(keys.arn, "mono") })),
      keys.root ? el("p", { cls: "info-line", text: t("nsKeysRoot") }) : null,
      el("p", { cls: "hint", text: t("nsKeysNote", { n: keys.idle_minutes }) }),
      forget,
    );
  }
  const field = (key, type) => el("input", { cls: "mono", attrs: { type, dir: "ltr", autocomplete: "off", spellcheck: "false", "aria-label": t(key) } });
  const id = field("nsKeyID", "text");
  const secret = field("nsSecret", "password");
  const token = field("nsToken", "password");
  const region = field("nsRegion", "text");
  const msg = el("div", { attrs: { role: "status" } });
  const save = el("button", { cls: "primary pressable", attrs: { type: "submit" }, text: t("nsKeysSave") });
  const form = el(
    "form",
    { cls: "keys-form", attrs: { autocomplete: "off" } },
    ...[
      ["nsKeyID", id],
      ["nsSecret", secret],
      ["nsToken", token],
      ["nsRegion", region],
    ].map(([k, i]) => el("label", { cls: "field" }, el("span", { text: t(k) }), i)),
    el("p", { cls: "hint", text: t("nsKeysNote", { n: keys.idle_minutes || 60 }) }),
    msg,
    save,
  );
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!id.value.trim() || !secret.value || !region.value.trim()) {
      msg.replaceChildren(el("p", { cls: "error", text: t("nsKeysMissing") }));
      return;
    }
    const body = { access_key_id: id.value.trim(), secret_access_key: secret.value, session_token: token.value, region: region.value.trim() };
    for (const i of [id, secret, token, region]) {
      i.value = "";
    }
    save.disabled = true;
    msg.replaceChildren(el("p", { cls: "hint", text: t("nsKeysChecking") }));
    try {
      await post("/api/v1/aws/credentials", body);
      render().catch(showError);
    } catch (e) {
      save.disabled = false;
      msg.replaceChildren(problem(e));
    }
  });
  return form;
}

// collect: collect-snapshot of the chosen AWS source into --out, after a
// confirmation; its progress is the live panel's.
function collect(status, keys) {
  if (!status.export_dir) {
    return el("p", { cls: "hint", text: t("nsCollectOff") });
  }
  const b = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("nsCollect") });
  b.addEventListener("click", async () => {
    const req = awsRequest(keys);
    if (!req.aws_profile && !req.aws_keys) {
      showError(new Error(t("nsCollectNeedsAWS")));
      return;
    }
    if (!(await ask(t("nsCollectConfirm")))) {
      return;
    }
    try {
      const r = await post("/api/v1/snapshots", { ...req, confirm: true });
      started(r.id, req);
    } catch (e) {
      showError(e);
    }
  });
  return el("div", { cls: "collect" }, el("p", { cls: "hint", text: t("nsCollectHint") }), b);
}

// ask: a yes or no dialog.
export function ask(text) {
  return new Promise((resolve) => {
    const yes = el("button", { cls: "primary pressable", attrs: { type: "button" }, text: t("yes") });
    const no = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("no") });
    const d = el("dialog", { cls: "picker" }, el("p", { text }), el("div", { cls: "actions" }, no, yes));
    document.body.append(d);
    let answer = false;
    yes.addEventListener("click", () => {
      answer = true;
      d.close();
    });
    no.addEventListener("click", () => d.close());
    d.addEventListener("close", () => {
      d.remove();
      resolve(answer);
    });
    d.showModal();
  });
}

function k8s(panel, src) {
  const ctxs = (src && src.k8s_contexts) || [];
  panel.append(
    el("fieldset", {}, el("legend", { text: t("nsContexts") }), ctxs.length ? ctxs.map((c) => box(c, choice.contexts)) : el("p", { cls: "hint", text: t("nsNoContexts") })),
  );
}

function options(panel) {
  const fixes = el("input", { attrs: { type: "checkbox" } });
  fixes.checked = choice.fixes;
  fixes.addEventListener("change", () => (choice.fixes = fixes.checked));
  const hide = el(
    "select",
    { attrs: { "aria-label": t("nsHideBelow") } },
    el("option", { attrs: { value: "" }, text: t("nsHideNone") }),
    ["critical", "high", "medium", "low"].map((s) => el("option", { attrs: { value: s }, text: t("sevWord_" + s) })),
  );
  hide.value = localStorage.getItem(HIDE) || "";
  hide.addEventListener("change", () => localStorage.setItem(HIDE, hide.value));
  panel.append(el("label", { cls: "choice" }, fixes, t("nsFixes")), el("label", { cls: "field" }, el("span", { text: t("nsHideBelow") }), hide));
}

function awsRequest(keys) {
  const roles = choice.roles
    .split(/\s+/)
    .map((r) => r.trim())
    .filter(Boolean);
  const req = { aws_profile: "", aws_keys: false, regions: [], aws_assume_roles: [], aws_external_id: "" };
  if (choice.aws === "profile" && choice.profile) {
    Object.assign(req, { aws_profile: choice.profile, regions: [...choice.regions] });
  } else if (choice.aws === "keys" && keys.set) {
    req.aws_keys = true;
  }
  if (req.aws_profile || req.aws_keys) {
    Object.assign(req, { aws_assume_roles: roles, aws_external_id: choice.externalID });
  }
  return req;
}

function request(keys) {
  const local = { root: choice.root, terraform: choice.terraform, k8s: choice.k8s, plans: choice.plans, snapshots: choice.snapshots, config: choice.config, baseline: choice.baseline };
  const any = local.terraform.length + local.k8s.length + local.plans.length + local.snapshots.length > 0;
  return { ...awsRequest(keys), k8s_contexts: [...choice.contexts], local: any || local.config || local.baseline ? local : null, fixes: choice.fixes };
}

// chosen: what the scan reads, each with a button that removes it.
function chosen(keys) {
  const items = [];
  const item = (kind, name, drop) => {
    const b = el("button", { cls: "link-button small", attrs: { type: "button" }, text: t("nsRemove") });
    b.addEventListener("click", () => {
      drop();
      render().catch(showError);
    });
    items.push(el("li", {}, el("span", { cls: "tag", text: t(kind) }), ltr(name, "mono"), b));
  };
  const each = (kind, list) => list.forEach((p) => item(kind, p, () => list.splice(list.indexOf(p), 1)));
  each("kTerraform", choice.terraform);
  each("kK8s", choice.k8s);
  each("kPlan", choice.plans);
  each("kSnapshot", choice.snapshots);
  if (choice.config) {
    item("kConfig", choice.config, () => (choice.config = ""));
  }
  if (choice.baseline) {
    item("kBaseline", choice.baseline, () => (choice.baseline = ""));
  }
  const a = awsRequest(keys);
  if (a.aws_profile) {
    item("kAWSProfile", a.aws_profile + (a.regions.length ? " · " + a.regions.join(", ") : ""), () => (choice.aws = "off"));
  }
  if (a.aws_keys) {
    item("kAWSKeys", "…" + keys.key_id_last4 + " · " + keys.account, () => (choice.aws = "off"));
  }
  if (a.aws_assume_roles.length) {
    item("kRoles", a.aws_assume_roles.join(", "), () => (choice.roles = ""));
  }
  each("kK8sCtx", choice.contexts);
  return items.length ? el("ul", { cls: "chosen-list" }, items) : el("p", { cls: "hint", text: t("nsNothing") });
}

async function startScan(btn, keys) {
  const req = request(keys);
  const local = req.local;
  if (!req.aws_profile && !req.aws_keys && !req.k8s_contexts.length && !(local && local.terraform.length + local.k8s.length + local.plans.length + local.snapshots.length)) {
    showError(new Error(t("nsNothing")));
    return;
  }
  btn.disabled = true;
  try {
    const r = await post("/api/v1/scans", req);
    started(r.id, req);
  } catch (e) {
    btn.disabled = false;
    if (e instanceof APIError && e.status === 409 && e.body.id) {
      started(e.body.id, req);
      return;
    }
    showError(e);
  }
}

// free is re-exported for the pages that show a server's message.
export { free };
