// The API of darb serve (docs/API.md), called with this tab's session: the
// HttpOnly cookie and the X-Darb-Session header.

const SESSION = "darb-session"; // sessionStorage: this tab, this origin only

export class APIError extends Error {
  constructor(status, message, body) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

// exchange trades the launch token (once) for the session: the server sets
// the cookie and returns the header secret.
export async function exchange(token) {
  const r = await fetch("/api/v1/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify({ token }),
  });
  const body = await r.json();
  if (!r.ok) {
    throw new APIError(r.status, body.error, body);
  }
  sessionStorage.setItem(SESSION, body.session);
}

export function hasSession() {
  return Boolean(sessionStorage.getItem(SESSION));
}

function headers(extra = {}) {
  return { "X-Darb-Session": sessionStorage.getItem(SESSION) || "", ...extra };
}

async function call(method, path, payload) {
  const init = { method, headers: headers(), credentials: "same-origin" };
  if (payload !== undefined) {
    init.headers = headers({ "Content-Type": "application/json" });
    init.body = JSON.stringify(payload);
  }
  const r = await fetch(path, init);
  const body = await r.json();
  if (!r.ok) {
    throw new APIError(r.status, body.error, body);
  }
  return body;
}

export const get = (path) => call("GET", path);

// download reads a file the server writes as an attachment (a report):
// its bytes and the name it gives.
export async function download(path) {
  const r = await fetch(path, { headers: headers(), credentials: "same-origin" });
  if (!r.ok) {
    const body = await r.json();
    throw new APIError(r.status, body.error, body);
  }
  const name = (/filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "") || [])[1] || "darb-report";
  return { blob: await r.blob(), name };
}
export const post = (path, payload = {}) => call("POST", path, payload);
export const del = (path) => call("DELETE", path);

// stream reads a scan's server-sent events (fetch, since EventSource cannot
// send the session header) and calls onEvent(type, data) for each; comments
// (the heartbeat) are skipped. It resolves when the stream ends, with the
// type of the last event (done or error ends a scan's stream).
export async function stream(id, onEvent, signal) {
  const r = await fetch("/api/v1/scans/" + encodeURIComponent(id) + "/events", {
    headers: headers(),
    credentials: "same-origin",
    signal,
  });
  if (!r.ok) {
    const body = await r.json();
    throw new APIError(r.status, body.error, body);
  }
  const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  let last = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) {
      return last;
    }
    buf += value;
    let end;
    while ((end = buf.indexOf("\n\n")) >= 0) {
      const frame = buf.slice(0, end);
      buf = buf.slice(end + 2);
      const ev = parse(frame);
      if (ev) {
        last = ev.type;
        onEvent(ev.type, ev.data);
      }
    }
  }
}

// parse reads one frame: "event: T" and "data: JSON" lines; a comment
// frame gives null.
function parse(frame) {
  let type = "";
  let data = "";
  for (const line of frame.split("\n")) {
    if (line.startsWith("event: ")) {
      type = line.slice(7);
    } else if (line.startsWith("data: ")) {
      data += line.slice(6);
    }
  }
  if (!type) {
    return null;
  }
  try {
    return { type, data: JSON.parse(data) };
  } catch {
    return null;
  }
}
