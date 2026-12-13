// The page's motion: presentation only. It reads the page and sets classes
// on <html> and custom properties (through setProperty) that design.css
// animates; it never fetches, never changes what the page says, and calls
// none of the other modules. With "reduce motion" asked for, it does
// nothing at all (and design.css draws no motion either). The one module
// it uses is dom.js's maskAccounts: a number it writes is masked as the
// page's own text is.
//
//   .fx-enter   a view arrives: its parts rise in, one after another.
//   .fx-await   a view is loading: a skeleton where it will be.
//   .fx-swap    simple ⇄ technical: only the words that change fade in.
//   count-up    a number shown first, or changed, runs up to its value.
//   ripple      a press spreads from where it was pressed.
//   spotlight   a soft light follows the pointer over a card.
//   theme       the new theme opens as a circle from the button (View
//               Transitions, where the browser has them).

import { maskAccounts } from "./dom.js";

const root = document.documentElement;
const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
const hover = window.matchMedia("(hover: hover)");
const view = document.getElementById("view-findings");
const timers = {};

// hold keeps class cls on <html> for ms milliseconds from now.
function hold(cls, ms) {
  root.classList.add(cls);
  clearTimeout(timers[cls]);
  timers[cls] = setTimeout(() => root.classList.remove(cls), ms);
}

function drop(cls) {
  clearTimeout(timers[cls]);
  root.classList.remove(cls);
}

// ---------- Views arriving ----------

const ENTER_MS = 1300;
let arriving = 0; // until when the next new content of the view is an arrival
let swapping = false; // the next new content follows simple ⇄ technical
let tabFrom = null; // the selected tab's box before a tab was pressed
let changedAt = -1; // when the view's content last changed

function overviewRoute() {
  return location.hash === "" || location.hash === "#/" || location.hash === "#";
}

// index.html loads this module first, so this runs before the page's own
// handler; if the page drew the new view already (in this same event),
// it has arrived.
window.addEventListener("hashchange", (e) => {
  if (calm.matches) {
    return;
  }
  if (overviewRoute()) {
    arriving = 0;
    drop("fx-await");
    hold("fx-enter", ENTER_MS);
    return;
  }
  if (changedAt >= e.timeStamp) {
    arrived();
    return;
  }
  // The view keeps its old content until the new one is read: hide it,
  // with a skeleton in its place, until the new content comes.
  arriving = performance.now() + 4000;
  hold("fx-await", 4000);
});

function arrived() {
  arriving = 0;
  drop("fx-await");
  hold("fx-enter", ENTER_MS);
  countUps(view);
}

new MutationObserver(() => {
  changedAt = performance.now();
  if (calm.matches) {
    return;
  }
  if (arriving && performance.now() < arriving) {
    arrived();
  } else if (swapping) {
    swapping = false;
    hold("fx-swap", 900);
  }
  if (tabFrom) {
    slideTab();
  }
}).observe(view, { childList: true });

// A view that fails to load draws nothing new: the page shows its error in
// #notice (or, for a lapsed session, the "gone" page) instead. The wait
// ends there, and the view keeps what it had, as it does without motion.
function failed() {
  const n = document.getElementById("notice");
  const g = document.getElementById("gone");
  const error = (n && !n.hidden && n.classList.contains("error")) || (g && !g.hidden);
  if (arriving && error) {
    arriving = 0;
    drop("fx-await");
  }
}
for (const id of ["notice", "gone"]) {
  const box = document.getElementById(id);
  if (box) {
    new MutationObserver(failed).observe(box, { childList: true, attributes: true, attributeFilter: ["hidden", "class"] });
  }
}

// The first load: what is in the page rises in; the cards when they come.
if (calm.matches) {
  root.classList.remove("fx-enter");
} else {
  hold("fx-enter", 2500);
  const kpis = document.getElementById("kpis");
  const once = new MutationObserver(() => {
    if (kpis.childElementCount) {
      once.disconnect();
      hold("fx-enter", ENTER_MS);
    }
  });
  once.observe(kpis, { childList: true });
}

// slideTab: the new selected tab's underline starts where the old one was
// and slides to its place (its box, from the left, in either language).
function slideTab() {
  const tab = view.querySelector('.tab[aria-selected="true"]');
  const from = tabFrom;
  tabFrom = null;
  if (!tab || !from) {
    return;
  }
  const to = tab.getBoundingClientRect();
  if (to.width <= 16 || Math.abs(from.left - to.left) < 1) {
    return;
  }
  tab.style.setProperty("--fx-dx", from.left - to.left + "px");
  tab.style.setProperty("--fx-sx", String((from.width - 16) / (to.width - 16)));
  tab.classList.add("fx-tab-slide");
  tab.addEventListener("animationend", () => tab.classList.remove("fx-tab-slide"), { once: true });
}

// ---------- Numbers ----------

const counting = new WeakMap(); // element → {last, shown, raf}

// count runs el's number (its text: digits with an optional prefix and
// suffix, "42" or "42%") up from `from`, ending on the page's own text.
function count(el, from) {
  const text = el.textContent;
  const m = /^(\D*?)(\d[\d,]*)(\D*)$/.exec(text);
  const s = counting.get(el) || { last: null, shown: 0, raf: 0 };
  counting.set(el, s);
  cancelAnimationFrame(s.raf);
  if (!m || calm.matches) {
    s.last = text;
    return;
  }
  const to = Number(m[2].replaceAll(",", ""));
  if (to === from || !Number.isFinite(to)) {
    s.shown = to;
    s.last = text;
    return;
  }
  const start = performance.now();
  const dur = Math.min(900, 380 + Math.abs(to - from) * 30);
  const step = (now) => {
    const k = Math.min(1, (now - start) / dur);
    const v = from + (to - from) * (1 - Math.pow(1 - k, 3));
    s.shown = k < 1 ? v : to;
    s.last = k < 1 ? maskAccounts(m[1] + Math.round(v).toLocaleString("en") + m[3]) : text;
    el.textContent = maskAccounts(s.last);
    if (k < 1) {
      s.raf = requestAnimationFrame(step);
    }
  };
  s.last = maskAccounts(m[1] + Math.round(from).toLocaleString("en") + m[3]);
  el.textContent = maskAccounts(s.last);
  s.raf = requestAnimationFrame(step);
}

// countUps: the counts of a view that just arrived, up from zero.
function countUps(box) {
  for (const el of box.querySelectorAll(".chip-count")) {
    count(el, 0);
  }
}

// follow: a number the page rewrites (the findings badge, the scan's
// percentage) runs from what it showed to its new value. Its own writes
// are told apart from the page's by their text.
function follow(id) {
  const el = document.getElementById(id);
  if (!el) {
    return;
  }
  new MutationObserver(() => {
    const s = counting.get(el);
    const now = el.textContent;
    if (s && now === s.last) {
      return;
    }
    count(el, s ? s.shown : 0);
  }).observe(el, { childList: true, characterData: true, subtree: true });
}

follow("findings-badge");
follow("progress-pct");

// ---------- Presses ----------

const RIPPLE = ".primary, .ghost, .chip, .nav, .icon-button, .row, .segmented > button";

document.addEventListener(
  "pointerdown",
  (e) => {
    if (calm.matches || e.button !== 0) {
      return;
    }
    const b = e.target.closest(RIPPLE);
    if (!b || b.disabled) {
      return;
    }
    const r = b.getBoundingClientRect();
    b.style.setProperty("--fx-x", e.clientX - r.left + "px");
    b.style.setProperty("--fx-y", e.clientY - r.top + "px");
    b.style.setProperty("--fx-r", String((Math.hypot(r.width, r.height) * 2) / 10));
    b.classList.remove("fx-ripple");
    void b.offsetWidth; // restart the animation
    b.classList.add("fx-ripple");
    b.addEventListener("animationend", () => b.classList.remove("fx-ripple"), { once: true });
  },
  { passive: true },
);

// Before the page handles a press (capture): note what is about to
// change, so the new content can move from the old.
document.addEventListener(
  "click",
  (e) => {
    if (calm.matches) {
      return;
    }
    const t = e.target.closest(".view-toggle > button, .tab");
    if (!t || !view.contains(t)) {
      return;
    }
    if (t.classList.contains("tab")) {
      const cur = view.querySelector('.tab[aria-selected="true"]');
      tabFrom = cur && cur !== t ? cur.getBoundingClientRect() : null;
    } else if (t.getAttribute("aria-pressed") !== "true") {
      swapping = true;
    }
  },
  true,
);

// ---------- Spotlight ----------

const SPOT = ".finding-row, .sum-card, .fs-row, .report-row, .panel";
let spotAt = null;
let spotRaf = 0;

document.addEventListener(
  "pointermove",
  (e) => {
    if (calm.matches || !hover.matches) {
      return;
    }
    spotAt = e;
    if (!spotRaf) {
      spotRaf = requestAnimationFrame(() => {
        spotRaf = 0;
        const el = spotAt.target instanceof Element ? spotAt.target.closest(SPOT) : null;
        if (el) {
          const r = el.getBoundingClientRect();
          el.style.setProperty("--mx", spotAt.clientX - r.left + "px");
          el.style.setProperty("--my", spotAt.clientY - r.top + "px");
        }
      });
    }
  },
  { passive: true },
);

// ---------- Theme and language ----------

let passing = false;

document.addEventListener(
  "click",
  (e) => {
    const b = e.target.closest("#theme-dark, #theme-light, #lang-en, #lang-ar");
    if (!b || passing || calm.matches || !document.startViewTransition || b.getAttribute("aria-pressed") === "true") {
      return;
    }
    // The page's own handler runs inside the transition, once the old
    // page is captured: the same press, the same change, drawn moving.
    e.stopImmediatePropagation();
    e.preventDefault();
    const theme = b.id.startsWith("theme-");
    if (theme) {
      const r = b.getBoundingClientRect();
      root.style.setProperty("--fx-vt-x", r.left + r.width / 2 + "px");
      root.style.setProperty("--fx-vt-y", r.top + r.height / 2 + "px");
      root.classList.add("fx-vt-theme");
    }
    const vt = document.startViewTransition(() => {
      passing = true;
      try {
        b.click();
      } finally {
        passing = false;
      }
    });
    vt.finished.finally(() => root.classList.remove("fx-vt-theme"));
  },
  true,
);
