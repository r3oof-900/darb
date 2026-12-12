// The simple view (Phase 10.2): a finding in one plain sentence made from
// fixed templates (never a model), a severity in words with a short
// reason, a glossary of terms, the coverage gaps in plain words, and an
// error box that says what happened and what to do next. Everything is
// built with the DOM; names stay left to right.

import "./strings10.js";
import { el, free, ltr } from "./dom.js";
import { currentLang, t, tx } from "./i18n.js";
import { shortName } from "./pathmap.js";

const MODE = "darb-view-mode";

// mode: "simple" (the default) or "technical", kept in localStorage.
export function mode() {
  return localStorage.getItem(MODE) === "technical" ? "technical" : "simple";
}

export function setMode(m) {
  localStorage.setItem(MODE, m === "technical" ? "technical" : "simple");
}

// toggle: the simple / technical switch; changed() runs after a change.
export function toggle(changed) {
  const b = (m, key) => {
    const btn = el("button", { attrs: { type: "button", "aria-pressed": String(mode() === m) }, text: t(key) });
    btn.addEventListener("click", () => {
      setMode(m);
      changed();
    });
    return btn;
  };
  return el("div", { cls: "segmented view-toggle", attrs: { role: "group", "aria-label": t("viewMode") } }, b("simple", "viewSimple"), b("technical", "viewTech"));
}

// who: the start of a path, in words.
function who(kind, id) {
  const name = ltr(shortName(id), "mono");
  switch (kind) {
    case "k8s:workload":
      return tx("whoWorkload", { name });
    case "k8s:serviceaccount":
      return tx("whoSA", { name });
    case "aws:iam:role":
      return tx("whoRole", { name });
    case "aws:iam:user":
    case "k8s:user":
      return tx("whoUser", { name });
    case "aws:ec2:instance":
      return tx("whoInstance", { name });
    case "net:internet":
      return [t("whoInternet")];
    case "aws:anonymous":
      return [t("whoAnonymous")];
  }
  return tx("whoOther", { name });
}

function via(kind, id) {
  const name = ltr(shortName(id), "mono");
  if (kind === "k8s:serviceaccount") {
    return tx("viaSA", { name });
  }
  if (kind === "aws:iam:role") {
    return tx("viaRole", { name });
  }
  return tx("viaOther", { name });
}

// template: the sentence of a path's crown jewel kind.
function template(kind) {
  switch (kind) {
    case "aws:secretsmanager:secret":
    case "k8s:secret":
      return "sentSecret";
    case "aws:s3:bucket":
      return "sentData";
    case "aws:kms:key":
      return "sentKey";
    case "aws:ssm:parameter":
      return "sentParam";
    case "aws:iam:account-root":
    case "aws:iam:role:any-permission":
    case "aws:iam:user:any-permission":
      return "sentAdmin";
  }
  return "sentAny";
}

// sentence: a path finding in one sentence, its names left to right,
// through at most two names between (the identities it goes through).
export function sentence(f) {
  const hops = f.hops || [];
  if (f.kind !== "path" || !hops.length) {
    return [f.title];
  }
  const first = hops[0];
  const last = hops[hops.length - 1];
  const head = el("span", {}, ...who(first.from_kind, first.from));
  const what = ltr(shortName(last.to), "mono");
  const s = el("span", {}, ...tx(template(last.to_kind), { who: head, what }));
  const mids = hops
    .slice(0, -1)
    .map((h) => [h.to_kind, h.to])
    .filter(([k]) => k === "k8s:serviceaccount" || k === "aws:iam:role")
    .slice(0, 2);
  if (!mids.length) {
    return [s];
  }
  const v = el("span", {});
  mids.forEach(([k, id], i) => {
    if (i > 0) {
      v.append(document.createTextNode(currentLang() === "ar" ? " ثم " : " then "));
    }
    v.append(...via(k, id));
  });
  return tx("sentVia", { s, via: v });
}

// reason: why a finding is as severe as it is, in a few words.
export function reason(f) {
  const hops = f.hops || [];
  const from = hops.length ? hops[0].from_kind : "";
  const cls = (f.jewel_classification || "").toLowerCase();
  if (from === "net:internet") {
    return t("reasonInternet");
  }
  if (from === "aws:anonymous" || f.rule === "DARB-PATH-003") {
    return t("reasonPublic");
  }
  if (cls.includes("pii") || cls.includes("personal")) {
    return t("reasonPII");
  }
  if (template(hops.length ? hops[hops.length - 1].to_kind : "") === "sentSecret") {
    return t("reasonSecret");
  }
  if (f.rule === "DARB-PATH-002") {
    return t("reasonAdmin");
  }
  return f.kind === "path" ? t("reasonData") : t("reasonConfig");
}

// badge: the severity as a coloured word, with its reason.
export function badge(f) {
  return el(
    "span",
    { cls: "sev-word " + f.severity },
    el("span", { cls: "sev " + f.severity, text: t("sevWord_" + f.severity) }),
    el("span", { cls: "sev-reason", text: reason(f) }),
  );
}

// GLOSSARY: terms with a one-line explanation.
const GLOSSARY = { IRSA: "gIRSA", KMS: "gKMS", RBAC: "gRBAC", IMDS: "gIMDS", IMDSv1: "gIMDS", IMDSv2: "gIMDS" };

// glossed: text with each glossary term wrapped in a tooltip.
export function glossed(text) {
  const out = [];
  let at = 0;
  for (const m of String(text).matchAll(/\b(IRSA|KMS|RBAC|IMDSv[12]|IMDS)\b/g)) {
    out.push(text.slice(at, m.index));
    out.push(term(m[1], GLOSSARY[m[1]]));
    at = m.index + m[0].length;
  }
  out.push(String(text).slice(at));
  return out.filter((x) => x !== "");
}

// pathTerms: "Path" and "Cut", each with its explanation (10.2.3).
export function pathTerms() {
  return el("p", { cls: "hint terms" }, term(t("termPath"), "gPath"), " · ", term(t("termCut"), "gCut"));
}

// term: a word with its explanation on hover and focus.
export function term(word, key) {
  return el("abbr", { cls: "term", text: word, attrs: { title: t(key), tabindex: "0" } });
}

// gapText: a coverage gap in plain words; for an access-denied one, the
// policy that would grant the call, ready to copy.
export function gapText(g) {
  const what = ltr(g.address || g.resource || g.api || g.source, "mono");
  const perm = permission(g);
  if (g.kind === "access-denied" && perm) {
    return { text: tx("gapAccess", { what, perm: ltr(perm, "mono") }), policy: policy(perm) };
  }
  return { text: tx("gapOther", { what, why: free(g.detail || g.kind) }), policy: "" };
}

// permission: the IAM action a gap's call needs (service:API), when known.
function permission(g) {
  if (!g.api) {
    return "";
  }
  if (g.api.includes(":")) {
    return g.api;
  }
  return g.service ? g.service + ":" + g.api : "";
}

function policy(action) {
  return JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: [action], Resource: "*" }] }, null, 2);
}

// copyButton copies text (the policy) to the clipboard.
export function copyButton(text) {
  const b = el("button", { cls: "ghost pressable small", attrs: { type: "button" }, text: t("gapCopy") });
  b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      b.textContent = t("gapCopied");
    } catch {
      b.textContent = t("gapCopy");
    }
  });
  return b;
}

// problem: an error as what happened and what to do next; a code alone is
// never shown.
export function problem(e) {
  const code = (e && e.body && e.body.code) || "";
  const next = t("next_" + code) !== "next_" + code ? t("next_" + code) : t("next_generic");
  return el(
    "div",
    { cls: "panel notice error problem", attrs: { role: "alert" } },
    el("p", { cls: "notice-title", text: t("errWhat") }),
    free((e && e.message) || String(e)),
    el("p", { cls: "notice-title", text: t("errNext") }),
    el("p", { text: next }),
  );
}
