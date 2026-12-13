// The AI explanation (Phase 9.3): the Settings page, the send dialog and
// the explanation it brings back. The key goes to the server once and
// never comes back (the page sees its last four characters). Nothing is
// sent before the dialog has shown the request whole, its host, and
// whether the host is this machine, and (once per provider and host) the
// person has ticked their consent; the server checks that consent too.
// The model's text is shown as text, labelled, beside darb's own results,
// which it changes in nothing.

import { APIError, del, get, post } from "./api.js";
import { el, free, icon, ltr } from "./dom.js";
import { currentLang, t, tx } from "./i18n.js";

const PROVIDERS = ["anthropic", "openai-compatible"];

// codeText: the page's words for an error's code, or the server's message.
function codeText(e) {
  const code = e instanceof APIError && e.body && e.body.code;
  const key = "llmCode_" + code;
  return code && t(key) !== key ? t(key) : "";
}

function errorNode(e) {
  const words = codeText(e);
  return el("div", { cls: "error", attrs: { role: "alert" } }, words ? el("p", { text: words }) : null, free(e.message || String(e)));
}

// ---------- Settings ----------

// settings draws the Settings page into root.
export async function settings(root) {
  const s = await get("/api/v1/llm");
  root.replaceChildren(el("div", { cls: "settings" }, aiSection(s)));
}

function field(label, input, hint) {
  return el("label", { cls: "field" }, el("span", { cls: "field-label", text: label }), input, hint ? el("span", { cls: "hint", text: hint }) : null);
}

function aiSection(s) {
  const form = el("form", { cls: "settings-form", attrs: { novalidate: true } });
  const provider = el("select", { attrs: { id: "llm-provider" } }, ...PROVIDERS.map((p) => el("option", { attrs: { value: p, selected: s.settings.provider === p }, text: t("provider_" + p) })));
  const url = el("input", {
    attrs: { id: "llm-url", type: "url", dir: "ltr", spellcheck: "false", autocomplete: "off", value: s.settings.base_url },
  });
  const model = el("input", { attrs: { id: "llm-model", type: "text", dir: "ltr", spellcheck: "false", autocomplete: "off", value: s.settings.model } });
  const key = el("input", { attrs: { id: "llm-key", type: "password", dir: "ltr", spellcheck: "false", autocomplete: "off", placeholder: t("keyPlaceholder") } });
  const redact = el("input", { attrs: { id: "llm-redact", type: "checkbox", checked: s.settings.redact_identifiers } });
  const urlField = field(t("apiURL"), url, t("apiURLHint"));
  const status = el("p", { cls: "settings-status", attrs: { role: "status" } });
  const error = el("div", { cls: "settings-error" });
  const sync = () => {
    const compat = provider.value === "openai-compatible";
    urlField.hidden = !compat;
    model.placeholder = compat ? "llama3.1" : t("modelDefault", { model: s.default_model });
  };
  provider.addEventListener("change", sync);
  sync();

  const save = el("button", { cls: "primary pressable", attrs: { type: "submit" } }, icon("check", 15), t("save"));
  const test = el("button", { cls: "ghost pressable", attrs: { type: "button", disabled: !s.ready } }, icon("pulse", 15), t("testConn"));
  const forget = el("button", { cls: "ghost pressable", attrs: { type: "button", hidden: !s.key.set } }, t("forgetKey"));
  const testOut = el("div", { cls: "test-result", attrs: { role: "status" } });

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    error.replaceChildren();
    const had = s.key.set && s.key.source === "page";
    try {
      const compat = provider.value === "openai-compatible";
      let next = await post("/api/v1/llm/settings", {
        provider: provider.value,
        base_url: compat ? url.value.trim() : "",
        model: model.value.trim(),
        redact_identifiers: redact.checked,
      });
      if (key.value.trim()) {
        next = await post("/api/v1/llm/key", { key: key.value.trim() });
        key.value = "";
      } else if (had && !next.key.set) {
        error.replaceChildren(el("p", { cls: "hint", text: t("keyForgotOnChange") }));
      }
      Object.assign(s, next);
      draw();
      status.textContent = t("saved");
    } catch (e) {
      key.value = "";
      error.replaceChildren(errorNode(e));
    }
  });
  forget.addEventListener("click", async () => {
    error.replaceChildren();
    try {
      Object.assign(s, await del("/api/v1/llm/key"));
      draw();
    } catch (e) {
      error.replaceChildren(errorNode(e));
    }
  });
  test.addEventListener("click", async () => {
    test.disabled = true;
    testOut.replaceChildren(el("span", { cls: "hint", text: t("testing") }));
    try {
      const r = await post("/api/v1/llm/test", {});
      testOut.replaceChildren(
        r.ok
          ? el("span", { cls: "test-ok" }, icon("check", 15), el("span", {}, ...tx("testOK", { model: ltr(r.model, "mono") })))
          : el("div", { cls: "test-fail" }, el("span", { text: t("testFail") }), free(r.reason)),
      );
    } catch (e) {
      testOut.replaceChildren(errorNode(e));
    } finally {
      test.disabled = !s.ready;
    }
  });

  const keyState = el("p", { cls: "key-state" });
  const where = el("p", { cls: "dest" });
  const draw = () => {
    forget.hidden = !s.key.set;
    test.disabled = !s.ready;
    where.replaceChildren(...dest(s));
    keyState.replaceChildren(...keyLine(s));
  };
  draw();

  form.append(
    field(t("provider"), provider),
    urlField,
    field(t("model"), model),
    field(t("apiKey"), key),
    keyState,
    el("p", { cls: "hint", text: t("keyMemory") }),
    el("label", { cls: "check" }, redact, el("span", {}, el("span", { cls: "check-label", text: t("redactIDs") }), el("span", { cls: "hint", text: t("redactHint") }))),
    where,
    error,
    el("div", { cls: "actions" }, save, test, forget),
    status,
    testOut,
    el("p", { cls: "hint", text: t("testHint") }),
  );
  return el(
    "section",
    { cls: "panel settings-panel", attrs: { "aria-labelledby": "ai-heading" } },
    el("div", { cls: "panel-title" }, el("span", { cls: "square-icon" }, icon("spark", 17)), el("h2", { attrs: { id: "ai-heading" }, text: t("aiSection") })),
    el("p", { cls: "hint", text: s.available ? t("aiIntro") : t("llmCode_llm_off") }),
    s.available ? form : null,
  );
}

function dest(s) {
  if (!s.host) {
    return [el("span", { cls: "hint", text: t("destNone") })];
  }
  return s.local
    ? [icon("shield", 14), el("span", {}, ...tx("destLocal", { host: ltr(s.host, "mono") }))]
    : [icon("cloud", 14), el("span", {}, ...tx("destRemote", { host: ltr(s.host, "mono") }))];
}

function keyLine(s) {
  const k = s.key;
  if (!k.set) {
    return [el("span", { text: s.local ? t("keyNotNeeded") : t("keyNone") })];
  }
  if (k.source === "env") {
    return [icon("lock", 14), el("span", {}, ...tx("keyFromEnv", { name: ltr(k.env_name, "mono") }))];
  }
  return [icon("lock", 14), k.last4 ? el("span", {}, ...tx("keySaved", { last4: ltr("…" + k.last4, "mono") })) : el("span", { text: t("keySavedShort") })];
}

// ---------- Explain with AI ----------

// button: "Explain with AI" (kind "finding", fp) or "AI summary" (kind
// "summary"); the explanation goes into out.
export function button(kind, fp, out) {
  const b = el("button", { cls: "ghost pressable ai-button", attrs: { type: "button" } }, icon("spark", 15), t(kind === "summary" ? "aiSummary" : "explainAI"));
  b.addEventListener("click", () => open(kind, fp, out));
  return b;
}

// open shows the send dialog: the request, exactly; its host; consent;
// then the explanation into out.
export async function open(kind, fp, out) {
  const body = el("div", { cls: "ai-body" });
  const error = el("div", { cls: "error", attrs: { role: "alert" } });
  const close = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("exportClose") });
  const send = el("button", { cls: "primary pressable", attrs: { type: "button", disabled: true } }, icon("spark", 15), t("send"));
  const dialog = el(
    "dialog",
    { cls: "export ai-dialog", attrs: { "aria-label": t("sendTitle") } },
    el("div", { cls: "export-head" }, el("h2", { text: t("sendTitle") })),
    body,
    error,
    el("div", { cls: "actions" }, close, send),
  );
  document.body.append(dialog);
  close.addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => dialog.remove());
  dialog.showModal();
  body.replaceChildren(el("p", { cls: "hint", text: t("exportLoading") }));
  let p;
  try {
    p = await post("/api/v1/llm/previews", { kind, fingerprint: fp || "", lang: currentLang() });
  } catch (e) {
    body.replaceChildren();
    error.replaceChildren(errorNode(e));
    if (e instanceof APIError && e.body && (e.body.code === "llm_not_ready" || e.body.code === "llm_off")) {
      error.append(el("a", { cls: "link-button", attrs: { href: "#/settings" }, text: t("openSettings"), on: { click: () => dialog.close() } }));
    }
    return;
  }
  const consent = el("input", { attrs: { type: "checkbox", id: "ai-consent", checked: p.consented, disabled: p.consented } });
  const sync = () => {
    send.disabled = !consent.checked;
  };
  consent.addEventListener("change", sync);
  let pretty = p.payload;
  let sent = null;
  try {
    sent = JSON.parse(p.payload);
    pretty = JSON.stringify(sent, null, 2);
  } catch {
    // shown as it is
  }
  // A summary sends every finding's evidence, the settings ones too: said
  // before the payload, with how many.
  const all = kind === "summary" && sent && Array.isArray(sent.findings) ? sent.findings.length : null;
  body.replaceChildren(
    el(
      "dl",
      { cls: "ai-facts" },
      el("dt", { text: t("sendTo") }),
      el("dd", {}, ...tx(p.local ? "sendLocal" : "sendRemote", { host: ltr(p.host, "mono") })),
      el("dt", { text: t("model") }),
      el("dd", {}, ltr(p.model, "mono")),
    ),
    ...(all === null ? [] : [el("p", { cls: "info-line", attrs: { role: "note" }, text: t("sendSummaryAll", { n: all }) })]),
    el("p", { cls: "hint", text: t(p.redacted_identifiers ? "sendWhatTokens" : "sendWhatPlain") }),
    el("pre", { cls: "ai-payload", attrs: { dir: "ltr", tabindex: "0" }, text: pretty }),
    el(
      "label",
      { cls: "ack" },
      consent,
      el("span", {}, ...tx(p.consented ? "consentGiven" : "consent", { host: ltr(p.host, "mono") })),
    ),
  );
  sync();
  send.addEventListener("click", async () => {
    send.disabled = true;
    error.replaceChildren();
    send.replaceChildren(icon("spinner", 15, "spinning"), t("sending"));
    try {
      const x = await post("/api/v1/llm/explanations", { id: p.id, consent: consent.checked && !p.consented });
      out.replaceChildren(result(x));
      out.hidden = false;
      dialog.close();
      out.scrollIntoView({ block: "nearest" });
    } catch (e) {
      send.replaceChildren(icon("spark", 15), t("send"));
      error.replaceChildren(errorNode(e));
    }
  });
}

// result: the explanation, labelled with its model, as text; or why it
// failed. The model's words are in the page's language: their direction
// is the text's own.
function result(x) {
  if (!x.ai_generated) {
    return el("div", { cls: "ai-result failed", attrs: { role: "alert" } }, el("p", { cls: "ai-label", text: t("aiFailed") }), free(x.note || ""));
  }
  const para = (label, text) =>
    text ? el("div", { cls: "ai-part" }, label ? el("h3", { cls: "fact-title", text: label }) : null, el("p", { cls: "ai-text", attrs: { dir: "auto" }, text })) : null;
  return el(
    "div",
    { cls: "ai-result" },
    el("p", { cls: "ai-label" }, icon("spark", 14), el("span", {}, ...tx("aiLabel", { model: ltr(x.model, "mono") }))),
    para("", x.summary),
    para(t("aiAttack"), x.attack),
    para(t("aiFix"), x.fix),
    el("p", { cls: "hint", text: t("aiDisclaimer") }),
  );
}

// outlet: where an explanation goes (hidden until there is one).
export function outlet() {
  return el("div", { cls: "ai-outlet", attrs: { hidden: true, "aria-live": "polite" } });
}
