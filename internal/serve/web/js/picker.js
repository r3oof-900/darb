// The "New scan" dialog: the names GET /api/v1/sources read from the
// configuration files (an AWS profile, regions, Kubernetes contexts). Only
// names are sent; the server checks each against the same list.

import { APIError, get, post } from "./api.js";
import { el, free } from "./dom.js";
import { t } from "./i18n.js";

// open shows the dialog; started(id) runs with the scan's id once it has
// started (or with the running scan's id, when one already runs).
export async function open(started) {
  const src = await get("/api/v1/sources"); // an error goes to the caller
  const error = el("p", { cls: "error", attrs: { role: "alert" } });
  const profile = el(
    "select",
    { attrs: { id: "pick-profile" } },
    el("option", { attrs: { value: "" }, text: t("pickerNone") }),
    src.aws_profiles.map((p) => el("option", { attrs: { value: p }, text: p })),
  );
  if (src.aws_profiles.length) {
    profile.value = src.aws_profiles[0];
  }
  const regions = boxes("region", src.regions);
  const contexts = boxes("context", src.k8s_contexts);
  const regionSet = el(
    "fieldset",
    {},
    el("legend", { text: t("pickerRegions") }),
    regions.length ? regions : el("p", { cls: "hint", text: t("pickerNoRegions") }),
    regions.length ? el("p", { cls: "hint", text: t("pickerRegionsHint") }) : null,
  );
  const sync = () => {
    regionSet.disabled = profile.value === "";
  };
  profile.addEventListener("change", sync);
  sync();
  const start = el("button", { cls: "primary pressable", attrs: { type: "submit" }, text: t("pickerStart") });
  const close = el("button", { cls: "ghost pressable", attrs: { type: "button" }, text: t("pickerCancel") });
  const form = el(
    "form",
    { attrs: { method: "dialog" } },
    el("h2", { text: t("pickerTitle") }),
    el(
      "fieldset",
      {},
      el("legend", {}, el("label", { attrs: { for: "pick-profile" }, text: t("pickerProfile") })),
      profile,
    ),
    regionSet,
    el(
      "fieldset",
      {},
      el("legend", { text: t("pickerContexts") }),
      contexts.length ? contexts : el("p", { cls: "hint", text: t("pickerNoContexts") }),
    ),
    el("p", { cls: "hint", text: t("pickerReadOnly") }),
    error,
    el("div", { cls: "actions" }, close, start),
  );
  const dialog = el("dialog", { cls: "picker", attrs: { "aria-label": t("pickerTitle") } }, form);
  document.body.append(dialog);
  close.addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => dialog.remove());
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const req = {
      aws_profile: profile.value,
      regions: profile.value ? ticked(regions) : [],
      k8s_contexts: ticked(contexts),
    };
    if (!req.aws_profile && !req.k8s_contexts.length) {
      error.textContent = t("pickerEmpty");
      return;
    }
    start.disabled = true;
    try {
      const r = await post("/api/v1/scans", req);
      sessionStorage.setItem("darb-scan-start-" + r.id, String(Date.now()));
      sessionStorage.setItem("darb-scan-sources-" + r.id, JSON.stringify(req));
      dialog.close();
      started(r.id);
    } catch (e) {
      start.disabled = false;
      if (e instanceof APIError && e.status === 409 && e.body.id) {
        dialog.close();
        started(e.body.id);
        return;
      }
      error.replaceChildren(free(e.message));
    }
  });
  dialog.showModal();
}

// boxes: a checkbox for each name.
function boxes(kind, names) {
  return names.map((n) =>
    el("label", { cls: "choice" }, el("input", { attrs: { type: "checkbox", value: n, "data-kind": kind } }), n),
  );
}

function ticked(labels) {
  return labels.map((l) => l.querySelector("input")).filter((i) => i.checked).map((i) => i.value);
}
