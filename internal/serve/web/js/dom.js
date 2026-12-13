// Building the page: every element is made with createElement (or
// createElementNS for SVG) and every text is set as text. Nothing from the
// server is ever parsed as HTML. A value computed here goes into a CSS
// custom property through the CSSOM (style.setProperty), never into a
// style attribute: the CSP allows none.

const SVG = "http://www.w3.org/2000/svg";

// The icons: 24×24 stroke paths.
const ICONS = {
  overview: "M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-3H4zM14 7h6V4h-6z",
  findings: "M4 6h16M4 12h16M4 18h10",
  scan: "M21 12a9 9 0 1 1-3-6.7M21 4v5h-5",
  wrench: "M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17v3h3l5.3-5.3a4 4 0 0 0 5.4-5.4l-2.4 2.4-2.4-.6-.6-2.4z",
  route: "M6 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM18 15a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM9 6h6a3 3 0 0 1 0 6H9a3 3 0 0 0 0 6h6",
  moon: "M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M5 19l1.5-1.5M17.5 6.5L19 5",
  shield: "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z",
  shieldCheck: "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7zM9 12l2 2 4-4",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-3.5-3.5",
  bell: "M6 8a6 6 0 1 1 12 0c0 7 3 8 3 8H3s3-1 3-8M10 20a2 2 0 0 0 4 0",
  pulse: "M3 12h4l3-8 4 16 3-8h4",
  graph: "M5 6a2 2 0 1 0 0-.01M19 18a2 2 0 1 0 0-.01M19 6a2 2 0 1 0 0-.01M7 6h10M19 8v8M6.5 7.5l11 9",
  warn: "M12 3l9 16H3zM12 10v4M12 17h.01",
  check: "M5 12l5 5 9-10",
  eye: "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
  lock: "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4",
  chev: "M9 6l6 6-6 6",
  spinner: "M21 12a9 9 0 0 0-9-9",
  cloud: "M7 18a5 5 0 0 1-.5-10A6 6 0 0 1 18 9a4.5 4.5 0 0 1-.5 9z",
  cube: "M12 2l9 5v10l-9 5-9-5V7zM3 7l9 5 9-5M12 12v10",
  entry: "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18zM3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18",
  identity: "M12 12a4 4 0 1 0 0-8a4 4 0 0 0 0 8zM4 21c1-4 4-6 8-6s7 2 8 6",
  access: "M15 7a4 4 0 1 1-3.5 6L5 19.5V21H3v-3l6.5-6.5A4 4 0 0 1 15 7z",
  jewel: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
  users: "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21c.8-3.5 3.5-5.5 7-5.5s6.2 2 7 5.5M16 3.5a4 4 0 0 1 0 7.5M18 15.5c2 .7 3.4 2.6 4 5.5",
  bucket: "M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3l-2 12c-.3 1.2-2.8 2-6 2s-5.7-.8-6-2zM4 7c0 1.7 3.6 3 8 3s8-1.3 8-3",
  server: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
  spark: "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z",
  gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
};

// Icons drawn filled (the pause and play marks).
const FILLED = {
  pause: "M6 4h4v16H6zM14 4h4v16h-4z",
  play: "M7 4l13 8-13 8z",
  stop: "M6 6h12v12H6z",
};

// el makes an element: el("div", {cls, text, attrs, on}, ...children).
// Children are elements or strings (a string becomes a text node).
export function el(tag, opts = {}, ...kids) {
  return fill(document.createElement(tag), opts, kids);
}

// svg makes an SVG element: svg("path", {attrs: {d: "…"}}).
export function svg(tag, opts = {}, ...kids) {
  return fill(document.createElementNS(SVG, tag), opts, kids);
}

// maskAccounts: s with every AWS account ID (exactly 12 digits, no letter
// or digit beside it) shown as XXXX… and its last four digits, as darb's
// HTML and Markdown reports show it (internal/report.MaskAccountIDs). The
// page writes every text through here: a screenshot never shows one.
export function maskAccounts(s) {
  return String(s).replace(/\d+/g, (run, at, all) => {
    const letter = (c) => c !== undefined && /[A-Za-z]/.test(c);
    return run.length === 12 && !letter(all[at - 1]) && !letter(all[at + run.length]) ? "XXXX…" + run.slice(8) : run;
  });
}

// Attributes a person reads: masked as text is.
const READ = new Set(["title", "aria-label", "alt", "placeholder"]);

function fill(node, { cls, text, attrs, on, vars } = {}, kids = []) {
  if (cls) {
    node.setAttribute("class", cls);
  }
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "style") {
        throw new Error("no style attribute: the CSP allows none");
      }
      if (v !== undefined && v !== null && v !== false) {
        node.setAttribute(k, v === true ? "" : READ.has(k) ? maskAccounts(v) : String(v));
      }
    }
  }
  if (vars) {
    setVars(node, vars);
  }
  if (on) {
    for (const [type, fn] of Object.entries(on)) {
      node.addEventListener(type, fn);
    }
  }
  if (text !== undefined) {
    node.textContent = maskAccounts(text);
  }
  for (const k of kids.flat()) {
    if (k !== null && k !== undefined && k !== false) {
      node.append(k instanceof Node ? k : maskAccounts(k));
    }
  }
  return node;
}

// setVars sets CSS custom properties (--x: 12px) through the CSSOM.
export function setVars(node, vars) {
  for (const [k, v] of Object.entries(vars)) {
    node.style.setProperty(k, String(v));
  }
}

// icon is an SVG icon (decorative: hidden from screen readers).
export function icon(name, size = 16, cls = "") {
  const filled = name in FILLED;
  const s = svg("svg", {
    cls: ("icon " + cls).trim(),
    attrs: {
      width: size,
      height: size,
      viewBox: "0 0 24 24",
      fill: filled ? "currentColor" : "none",
      stroke: filled ? "none" : "currentColor",
      "stroke-width": 2,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
      focusable: "false",
    },
  });
  s.append(svg("path", { attrs: { d: filled ? FILLED[name] : ICONS[name] || ICONS.findings } }));
  return s;
}

// placeIcons fills each [data-icon] placeholder of the page with its icon.
export function placeIcons(root = document) {
  for (const p of root.querySelectorAll("[data-icon]")) {
    p.replaceChildren(icon(p.dataset.icon, Number(p.dataset.size || 16)));
  }
}

// free: free text from the engine or AWS (an SDK error, a suggestion, a
// detail) as a block of its own, left to right and aligned to the line's
// start; it never shares a line with the page's own words. IDs in it
// (ARNs, addresses) are code.
// An edge's "->" is shown as "→": a line never breaks after its "-".
export function free(text, cls = "") {
  return el("span", { cls: ("free " + cls).trim(), attrs: { dir: "ltr" } }, ...withIDs(String(text).replaceAll(" -> ", " → ")));
}

// ltr: a name (a service, a resource, an ARN, a region) kept left to right
// in an isolated element, in Arabic too: its letters never mix with the
// sentence around it, and a name too long is cut at its end ("Secrets Ma…").
// A name that may be cut (cls trunc) shows whole in its title.
export function ltr(text, cls = "") {
  const title = cls.split(" ").includes("trunc") ? text : null;
  return el("bdi", { cls: ("ltr " + cls).trim(), attrs: { dir: "ltr", title }, text });
}

// chain: a path, its names joined by → , left to right in both languages.
export function chain(names, cls = "") {
  const text = names.join(" → ");
  return el("bdi", { cls: ("ltr chain " + cls).trim(), attrs: { dir: "ltr", title: text }, text });
}

// An identifier in a fix's text: an ARN, a Kubernetes object, a Terraform
// address, or any other long token without spaces.
const ID = /\b(?:arn:[^\s,;()"']+|k8s:[^\s,;()"']+|(?:aws|kubernetes)_[a-z0-9_]+(?:\.[\w-]+)+)|[^\s,;()"']{32,}/g;

// withIDs: text as nodes, each identifier in it a <code> (monospace, and
// the only part that may break anywhere); the rest stays text.
export function withIDs(text) {
  const s = String(text);
  const out = [];
  let at = 0;
  for (const m of s.matchAll(ID)) {
    const id = m[0].replace(/[.:]+$/, "");
    if (m.index > at) {
      out.push(s.slice(at, m.index));
    }
    out.push(el("code", { cls: "id", attrs: { dir: "ltr" }, text: id }));
    at = m.index + id.length;
  }
  if (at < s.length) {
    out.push(s.slice(at));
  }
  return out;
}

export function $(id) {
  return document.getElementById(id);
}

// show and hide an element (the hidden attribute).
export function shown(node, yes) {
  node.hidden = !yes;
}
