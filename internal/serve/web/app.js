// darb serve (PR 8.1): trade the link's launch token for a session, then
// show what this server is. Text only is written to the page
// (textContent): nothing from the server is parsed as HTML.

const SESSION = "darb-session"; // sessionStorage: this tab, this origin only

function say(text) {
  document.getElementById("state").textContent = text;
}

// exchange trades the launch token (once) for the session: the server sets
// the HttpOnly cookie and returns the header secret.
async function exchange(token) {
  const r = await fetch("/api/v1/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify({ token }),
  });
  const body = await r.json();
  if (!r.ok) {
    throw new Error(body.error);
  }
  sessionStorage.setItem(SESSION, body.session);
}

// api calls the API with the session's header secret (the cookie goes too).
async function api(path) {
  const r = await fetch(path, {
    headers: { "X-Darb-Session": sessionStorage.getItem(SESSION) || "" },
    credentials: "same-origin",
  });
  const body = await r.json();
  if (!r.ok) {
    throw new Error(body.error);
  }
  return body;
}

async function main() {
  const m = /^#token=([A-Za-z0-9_-]+)$/.exec(location.hash);
  if (m) {
    history.replaceState(null, "", location.pathname); // the token leaves the address bar
    try {
      await exchange(m[1]);
    } catch (e) {
      say(e.message);
      return;
    }
  }
  if (!sessionStorage.getItem(SESSION)) {
    say("Open the link darb serve printed. Each link works once, and a new tab needs a new link.");
    return;
  }
  try {
    const s = await api("/api/v1/status");
    document.getElementById("version").textContent = s.version;
    document.getElementById("commit").textContent = s.commit;
    document.getElementById("catalog").textContent = s.rule_catalog;
    document.getElementById("status").hidden = false;
    say("Connected.");
  } catch (e) {
    say(e.message);
  }
}

main();
