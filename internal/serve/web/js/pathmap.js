// The path map: the nodes and edges of GET /api/v1/graph, in four lanes
// (entry points, identities, access, crown jewels). The most severe paths
// are always drawn; a selected path is red over them, with a flow along
// it, and the others fade. Intended access is dashed.

import { el, icon, ltr, setVars, svg } from "./dom.js";
import { num, t } from "./i18n.js";

const LANES = ["entry", "identity", "access", "jewel"];
const X = [14, 254, 494, 718]; // each lane's left edge
const W = 900;
const NODE_W = 168;
const NODE_H = 54;
const TOP = 50; // below the lane labels
const MIN_H = 520;

// shortName: the part of an identity worth showing on a node (an ARN's
// resource, a Kubernetes object's name); the full identity is in its label.
export function shortName(id) {
  let s = String(id);
  const arn = /^arn:[^:]*:[^:]*:[^:]*:[^:]*:(.+)$/.exec(s);
  if (arn) {
    s = arn[1];
  }
  const parts = s.split(/[/:]/).filter((p) => p && p !== "*");
  return parts.length ? parts[parts.length - 1] : s;
}

// kindLabel: a node kind as a reader says it (aws:iam:role → iam role).
function kindLabel(kind) {
  const parts = String(kind).split(":");
  return parts.length > 1 ? parts.slice(1).join(" ") : String(kind);
}

// draw fills the map element with graph g. selected is the fingerprint of
// the selected path, or ""; order is the fingerprints of the paths, most
// severe first; pick(fp) selects a path.
export function draw(map, g, selected, order, pick) {
  map.replaceChildren();
  map.classList.toggle("picked", selected !== "");
  const lanes = LANES.map(() => []);
  for (const n of g.nodes) {
    lanes[Math.max(0, LANES.indexOf(n.lane))].push(n);
  }
  const most = Math.max(1, ...lanes.map((l) => l.length));
  const h = Math.max(MIN_H, TOP + most * (NODE_H + 10) + 16);
  setVars(map, { "--map-h": h + "px" });
  fit(map);

  const at = new Map(); // node id → {x, y, lane}
  lanes.forEach((nodes, li) => {
    const n = nodes.length;
    const room = h - TOP - 16;
    const step = n > 1 ? Math.min(116, (room - NODE_H) / (n - 1)) : 0;
    const start = TOP + (room - ((n - 1) * step + NODE_H)) / 2;
    nodes.forEach((node, i) => at.set(node.id, { x: X[li], y: Math.round(start + i * step), lane: li }));
  });

  LANES.forEach((_, i) => {
    map.append(el("span", { cls: "lane-label", text: t("lanes")[i], vars: { "--x": X[i] + "px" } }));
  });

  const onPath = (e) => selected !== "" && e.paths.includes(selected);
  const edges = svg("svg", { cls: "edges", attrs: { width: W, height: h, "aria-hidden": "true" } });
  // Edges off the selection first, so the selected path is drawn on top.
  const sorted = [...g.edges].sort((a, b) => Number(onPath(a)) - Number(onPath(b)));
  for (const e of sorted) {
    const a = at.get(e.from);
    const b = at.get(e.to);
    if (!a || !b) {
      continue;
    }
    const { d, x2, y2 } = curve(a, b);
    const on = onPath(e);
    const intended = Boolean(e.intended);
    // A part (the read, decrypt or key a derived read stands for) is drawn
    // thinner, without the glow and flow: it belongs to the path, but it is
    // not another route.
    const main = on && !intended && !e.part;
    if (main) {
      edges.append(svg("path", { cls: "edge-glow", attrs: { d } }));
    }
    const cls = "edge" + (intended ? " intended" : "") + (e.part ? " part" : "") + (on ? " on" : "");
    edges.append(svg("path", { cls, attrs: { d } }));
    if (main) {
      edges.append(svg("path", { cls: "edge-flow", attrs: { d } }));
      edges.append(svg("circle", { cls: "edge-end", attrs: { cx: x2, cy: y2, r: 4 } }));
    }
  }
  map.append(edges);

  const through = pathsThrough(g, order);
  for (const n of g.nodes) {
    const p = at.get(n.id);
    const fps = through.get(n.id) || [];
    const on = selected !== "" && fps.includes(selected);
    const count = fps.length === 1 ? t("inPath") : t("inPaths", { n: num(fps.length) });
    const tip = t("kinds")[n.lane] + " · " + count;
    map.append(
      el(
        "button",
        {
          cls: "node" + (n.lane === "jewel" ? " jewel" : "") + (on ? " on" : ""),
          attrs: { type: "button", "aria-label": n.id + ", " + tip, title: n.id },
          vars: { "--x": p.x + "px", "--y": p.y + "px" },
          on: { click: () => next(fps, selected, pick) },
        },
        el("span", { cls: "node-icon" }, el("span", { cls: "pulse" }), el("span", {}, icon(n.lane, 15))),
        el(
          "span",
          { cls: "node-text" },
          ltr(shortName(n.id), "node-name trunc"),
          ltr(kindLabel(n.kind), "node-sub trunc"),
        ),
        el("span", { cls: "tip", text: tip }),
      ),
    );
  }
}

// empty shows a message in place of the map.
export function empty(map, text) {
  map.replaceChildren(el("p", { cls: "map-empty", text }));
  setVars(map, { "--map-h": MIN_H + "px" });
  fit(map);
}

// fit scales the map (drawn 900 px wide, as the design) down to its
// panel's width; below 70 % it scrolls instead.
export function fit(map) {
  const room = map.parentElement.clientWidth;
  const z = room > 0 ? Math.min(1, Math.max(0.7, room / W)) : 1;
  setVars(map, { "--map-zoom": z.toFixed(3) });
}

// curve: a Bézier from a's side to b's, as the design draws them: left to
// right between lanes; around the side within one lane; right to left
// back to an earlier lane.
function curve(a, b) {
  const ya = a.y + NODE_H / 2;
  const yb = b.y + NODE_H / 2;
  let x1;
  let x2;
  let mx;
  if (b.lane > a.lane) {
    x1 = a.x + NODE_W;
    x2 = b.x;
    mx = (x1 + x2) / 2;
    return { d: `M${x1} ${ya} C${mx} ${ya} ${mx} ${yb} ${x2} ${yb}`, x2, y2: yb };
  }
  if (b.lane === a.lane) {
    x1 = a.x + NODE_W;
    x2 = b.x + NODE_W;
    mx = x1 + 36;
    return { d: `M${x1} ${ya} C${mx} ${ya} ${mx} ${yb} ${x2} ${yb}`, x2, y2: yb };
  }
  x1 = a.x;
  x2 = b.x + NODE_W;
  mx = (x1 + x2) / 2;
  return { d: `M${x1} ${ya} C${mx} ${ya} ${mx} ${yb} ${x2} ${yb}`, x2, y2: yb };
}

// pathsThrough: for each node, the drawn paths through it, most severe
// first.
function pathsThrough(g, order) {
  const m = new Map();
  const add = (id, fps) => {
    const s = m.get(id) || new Set();
    fps.forEach((fp) => s.add(fp));
    m.set(id, s);
  };
  for (const e of g.edges) {
    add(e.from, e.paths);
    add(e.to, e.paths);
  }
  const rank = (fp) => {
    const i = order.indexOf(fp);
    return i < 0 ? order.length : i;
  };
  const out = new Map();
  for (const [id, s] of m) {
    out.set(id, [...s].sort((a, b) => rank(a) - rank(b)));
  }
  return out;
}

// next: a node's click selects the most severe path through it, then the
// next one on each click.
function next(fps, selected, pick) {
  if (!fps.length) {
    return;
  }
  const i = fps.indexOf(selected);
  pick(fps[(i + 1) % fps.length]);
}
