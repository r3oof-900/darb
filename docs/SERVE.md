# darb serve — the local web interface and its threat model

`darb serve` runs a web server on your machine and opens it in your
browser. The interface calls the same engine the command line runs; it has
no analysis of its own. This page is its security design as of v0.3.0:
the server, live scans, the overview, the findings and the fixes,
remediation on demand, exported fixes, the AI explanation, and (Phase 10)
local files, AWS keys typed in the page and every other command (below).

```sh
darb serve                       # a free port; opens the browser
darb serve --snapshot DIR        # scans the bundle once, at start, and serves its report
darb serve --port 8765           # a fixed port
darb serve --no-browser          # prints the link instead
darb serve --aws-region us-east-1 --aws-region ap-southeast-2   # regions live scans may choose
darb serve --out ~/darb-fixes    # the page may export fixes into new folders of this directory
darb serve --allow-dir ~/infra   # the page may scan files below this directory (repeatable; default .)
```

The data comes from two places: `--snapshot DIR`, scanned at start exactly
as `darb scan --aws-snapshot DIR` scans it, and **live scans** the page
starts by naming an AWS profile, regions and kubeconfig contexts among those
the server read from your configuration files (`GET /api/v1/sources`). A
live scan runs `darb scan --live-aws`'s pipeline, read only, one at a time,
and its report replaces the one served. The API reads the report from
memory (docs/API.md). Three routes take more than names: local paths, only below an
`--allow-dir` directory; AWS keys typed in the page, kept in memory for
the session; and assume-role ARNs (below). Without `--out`, nothing is ever written; with it, a fix's
files are written only into a new folder of that directory, after you
read them and confirm (below). Exit codes: `2` for a bad argument, `4` when the server cannot
start (a port in use), `0` when it is stopped; a snapshot that cannot be
scanned gives `darb scan`'s code (`2` for a bundle that is not one).

## Threats

The server holds what a scan holds (a ranked map of how to breach an
estate), and later starts live scans with your credentials and writes
fixes. Whoever talks to it must be you, from the page it served:

| Threat | Control |
|---|---|
| Another machine on the network | It listens on `127.0.0.1` only. No option changes the address in this version. |
| A web page you visit makes your browser call the server (CSRF) | Every API call needs a session; a request that changes something needs this server's `Origin` (and `Sec-Fetch-Site: same-origin` when sent), and a POST a JSON body (`415` otherwise), which a form cannot send. No CORS headers, ever. |
| DNS rebinding (a page whose name resolves to 127.0.0.1) | `Host` must be `127.0.0.1:<port>` or `localhost:<port>` (`421` otherwise). |
| Another local service on another port of 127.0.0.1 receives the session cookie (cookies are not isolated by port) | The cookie alone opens nothing: every call also needs the `X-Darb-Session` secret, which the page keeps in `sessionStorage` (per origin, the port included, and per tab). |
| Another user of the machine reads the link from a process list | The browser opens a launch file, not the link: the token is never on a command line. |
| A stolen link | The launch token works once and is dead after ten minutes (or after 20 wrong tokens). |
| A local process sends 20 wrong tokens | The launch token is dropped: nobody can open a session with that link any more. This only denies access, it never grants any; restart `darb serve` for a new link. Accepted. |
| Script injection into the page | A strict Content-Security-Policy (`default-src 'self'`, no `unsafe-inline`, no `unsafe-eval`, no `data:`, `frame-ancestors 'none'`). The page builds every element with the DOM (`createElement`, `createElementNS`) and writes text only (`textContent`): nothing is parsed as HTML, no `innerHTML`. No inline script or style: a value the script computes is a CSS custom property set through the CSSOM. Tests check each of these in the embedded files. |
| Clickjacking, leaks through headers | `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy` and `-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`. |
| Secrets reaching the browser or a log | No AWS key, kubeconfig or other secret is ever sent to the page (it names a profile or context; the server resolves credentials through the standard chain). The token, cookie and header secret are never logged; logs go through the redacting handler. No `.env` file is read. |
| Assets from elsewhere | Every file the page loads is embedded in the binary (`go:embed`): no CDN, no web font service; it works offline. The fonts are darb's own copies, unmodified, with their licences (`internal/serve/web/fonts/README.md`); a test checks each against its SHA-256. |
| Slow or huge requests | Header, read, write and idle timeouts; a request body is at most 1 MiB. |
| The page names a file, a profile it should not, or a flag (a live scan) | A scan request holds names only, each of which must be one the server listed from the AWS config file and the kubeconfig (`400` otherwise); no path and no free text. Each name is passed joined to its flag (`--aws-profile=NAME`), never read as a flag. |
| Credentials of a live scan | Resolved in the server by the AWS SDK's standard chain and client-go, never sent to the page. `/sources` reads the AWS config file, **not the credentials file**, and returns only names. The scan is `darb scan`'s: read-only calls only (docs/PERMISSIONS.md); no `remediate --write`. |
| A secret in a scan's events (an SDK error that quotes one) | A log line or an error is a code and its values; its only free text, `detail` (an SDK error), goes through `internal/redact`, and one that holds a secret is withheld whole and says only which formats it held. |
| A slow or absent page during a scan | The scan never waits for the page: its events are kept in memory, `progress` coalesced to the latest counts, log lines capped at 1000; each write to the page has a 10 s deadline. One scan at a time (`409`); cancel stops its calls through its context, and so does stopping the server. |
| A name in an exported script runs as a command (a role, user, group or policy name holding `'`, `"`, `$(…)`, a backtick, `;`, a newline, or starting with `--`) | Every value enters `aws.sh` through one function, `export.Quote` (single quotes, each `'` inside written `'''`), joined to its flag (`--role-name='…'`); no command is built by joining raw text. A comment or a Markdown code span escapes control characters, so a name never starts a line. A golden test of malicious names parses `aws.sh` and `plan.md`'s undo block as bash (`mvdan.cc/sh`) and checks the script calls only its fixed programs, runs exactly its steps' commands, and reads each name back byte for byte as one word. |
| An exported fix applied to an account that changed since the scan | Each file says first when and from what the data was collected. Before each step replaces or deletes a document, `aws.sh` reads the account's document and compares it with `before/`; if they differ it stops and changes nothing. Both documents are read into variables first, so a failed read or `jq` stops the script (`set -e`); an empty or `null` one stops it too. It stops before any step if `aws`, `jq` or `diff` is missing. A test runs the script with bash, the real `jq` and a fake `aws` (CI, Linux and macOS): a match, a mismatch, no `jq`, a failed read, malicious names. |
| An export that removes a grant without your knowing | A fix that revokes a grant or deletes a policy is exported only with a separate confirmation; no delete otherwise, and never `--force`. |
| The page writes a file where it should not | Only with `--out DIR`, checked at start: it must exist and be a directory, not inside `--snapshot`'s bundle, and (Linux, macOS) writable by its owner only (`chmod go-w`); otherwise `darb serve` stops with exit `2`. Every write goes through an `os.Root` of that directory: a path cannot leave it, by `..` or a link. The page sends only a preview's hash, never a path; a file's path is `internal/export`'s, checked again. Each export is a new folder (`0700`, files `0600`), written in a hidden temporary folder and renamed into place; nothing is overwritten, and a failure leaves nothing behind. |
| An export written without being read, or twice, or from stale data | The page shows every file whole before it can write it. Writing needs the preview's hash and the confirmation "I read the files and know they are built on data from <time>", plus one for a live scan's fix (verified in darb's model only) and one for a revoke. A preview is written once, within 10 minutes; at most 20 are kept, each at most 5 MiB of files. |
| The AI explanation's key read back by the page, a log or a file | The key is sent once (`POST /api/v1/llm/key`) and kept in darb serve's memory only: never written, never logged, never in an answer (the page sees its last four characters, none for a key shorter than 12). A provider's error that quotes it shows `[key]`. It is gone when darb serve stops or the page forgets it. |
| The key sent to a host it was not given for | It is bound to the provider and host it was entered for: changing either in Settings forgets it. A key from the environment (`ANTHROPIC_API_KEY`, `DARB_LLM_API_KEY`, read at start) goes only to its provider, and for `openai-compatible` to the host Settings name, which the person chose and the send dialog shows. |
| Evidence sent without the person knowing what, or where | Nothing is sent from a page that has not first shown the request exactly as it goes (after redaction, and tokens when set), its host, and whether that host is this machine. The server sends a preview only with this session's consent for that provider and host ("I agree to send this to <host>"), given in the dialog and asked again after any change of provider or host. A preview is sent once, within 10 minutes, by the session that made it; at most 20 are kept. "Test connection" sends a fixed request with no report data. |
| The provider answers with a redirect to another host | Refused: the client never follows a redirect, so the key and the evidence go to no other host (darb's `llmhttp.NoRedirects`, shared by both providers). |
| An unencrypted connection to a model | `https://` only, or `http://` when the host is literally `127.0.0.1`, `localhost` or `::1` (a model on this machine). |
| The model's answer taken for darb's result, or used to inject | The answer is checked against its schema (exactly `summary`, `attack`, `fix`), stripped of control and bidi characters, shown as text (`textContent`), labelled "AI-generated explanation" with its model, beside darb's own fields. No scan, score, fix or export reads it. |
| darb running a fix | darb runs nothing: it writes files and you run them. `internal/export` is pure (no I/O, no `os/exec`); `aws.sh` starts with `set -euo pipefail`, names the profile and region only (no credential), and `plan.md` gives the command that undoes each step. |

## The session

1. At every start the server makes a **launch token**: 256 bits from
   `crypto/rand`, in the link's fragment:
   `http://127.0.0.1:<port>/#token=…`. A fragment is never sent to a
   server, so the token is in no request line and no log.
2. The page reads the fragment, removes it from the address bar, and sends
   the token once in the body of `POST /api/v1/session`. The server
   compares it in constant time and drops it: the link works once.
3. In return the page gets a **session**: a cookie (`darb_session_<port>`,
   `HttpOnly; SameSite=Strict; Path=/`, no expiry: it ends with the browser
   session) and a header secret, each 256 bits, neither the launch token.
4. Every other API call needs both: the cookie and `X-Darb-Session`.
   Without them, `401`.

A link used already, a page opened without one, or a session the server
no longer knows (it was restarted) shows one message and nothing else:
the link has ended; restart `darb serve`, or press Enter in its terminal
for a new link.

The cookie has no `Secure` attribute: the server speaks plain HTTP on
127.0.0.1, where not every browser keeps a `Secure` cookie. The header
secret is what binds a session to the page.

**A new link for a new tab.** `sessionStorage` belongs to one tab, so a
new tab (or a browser restarted) needs a new link. When standard input is
an interactive terminal, press Enter where `darb serve` runs: it prints a
new link, whose new launch token replaces the one before (an unused earlier
link stops working); sessions already open stay valid. When it is not a
terminal (a pipe, a service), nothing is read from it: restart `darb serve`
for a new link.

**When the server stops** every session ends: they are in memory only.

## The launch file

Opening the browser on the link itself would put the token on the
opener's command line, which other users of the machine can read. So the
server writes a small HTML file and opens that instead:

- in your cache directory, `<os.UserCacheDir()>/darb/` (directory `0700`,
  file `0600`, named `darb-open-*.html`). Not `/tmp`: a browser installed
  as a Snap (Firefox and Chromium on Ubuntu) cannot read it;
- it redirects to the link with a `<meta http-equiv="refresh">` and links to
  it, with no script;
- it is removed as soon as the token is used, and when the server stops.
  At start the server removes the launch files a crashed run left behind.
  Even one that stays is harmless: its token was used once or is more than
  ten minutes old;
- the browser is started with a fixed program per system (`xdg-open`,
  `open`, `rundll32 url.dll,FileProtocolHandler`) and fixed arguments,
  never through a shell. If that fails, or with `--no-browser`, the link is
  printed instead and the server runs on.

**Nothing is stored on disk except the launch file described above** (and
what you ask for: a fix's files, written into a new folder of the
directory you chose with `--out`). A live scan's report and events stay in
memory.

## The page

The overview shows the loaded report and the live scan:

- the live scan, from its events only: the radar, a card per service, the
  progress and the activity log. "Pause" pauses the view (the scan goes
  on, and the events wait for "Resume"); "Cancel" cancels the scan. With
  no scan running it shows the last one's result, and "New scan" opens the
  choice of names from `GET /api/v1/sources`;
- four cards: the attack paths, the critical findings, the changes that
  close every path, and the coverage gaps;
- the path map (`/graph?top=6`): always the top paths; a path chosen is
  drawn over them in red, with a flow along it, and the others fade;
  intended access is dashed;
- the most dangerous paths, and the fix of the one chosen (`/fixes`).

The findings (`#/findings`) list every finding of the report
(`/findings`): a filter by severity, the coverage (`/coverage`; its gaps
open into a list, also from the overview's gaps card), a search and a
sort; each row shows the path's names and its fix in a few words. A
finding's page (`#/findings/<fingerprint>`) shows its path node by node
(lanes from `/graph`, the cut marked), the cheapest fix step by step
(decisions first; a fix that only decides unknowns costs "Decision", not
0), the alternative, what would decide an unconfirmed path, the evidence,
the location and the explanation. Each name of a path carries its lane's
icon (entry, identity, access, crown jewel), its kind in the title.

The fixes (`#/fixes`) list every distinct change of the paths' cheapest
fixes once: the decisions first (an unknown to decide; no permission
changes), then the changes, those in the most paths first, each with the
paths whose fix includes it (and whether it closes each alone), then the
paths with no fix within the constraints. A decision closes nothing: it
decides a path (intended, the path goes; not, it is confirmed and needs a
change), so the summary, the overview's changes card and a finding's
page count decided paths apart from closed ones. The server remediates a
path on demand (`/fixes/{fingerprint}/remediation`): the same
plans, patch and verifications as `darb remediate`, as text. On a live scan
a fix is verified in darb's model only (no files to rescan), and
remediating calls neither AWS nor the cluster. "Preview & export fix" (on
the overview and on a finding's page) opens the export dialog below; it is
disabled, with why, without `--out` or for a path with no fix. darb never
runs a command, and AWS commands are only ever shown.

Arabic and English (`dir="rtl"` for Arabic), dark and light: the choice is
kept in the browser's `localStorage`. With `prefers-reduced-motion`, nothing
moves. The fonts (Cairo; JetBrains Mono for technical names and numbers)
are served by darb (`/fonts/…`, their licences beside them). A path, an
ARN or a resource name is shown left to right in an isolated element, in
Arabic too. Free text from the engine or AWS (a fix's policy or
suggestion, an SDK error, a gap's detail, an error message) is never
inside a translated sentence: it is a left-to-right block of its own,
under the page's own words.

## Local files (`--allow-dir`)

`darb serve --allow-dir DIR` (repeatable; the current directory when not
given) names the directories the page may scan files from. Every
directory is checked at start: it must exist and be a directory, or the
server does not start (exit `2`).

- **Browse** (`GET /api/v1/fs`) lists one directory below an allowed
  root: names and kinds (`dir`, `json`, `yaml`) only, never a size, a
  date or a file's content. Hidden entries are left out; a symbolic link
  is listed only if it resolves inside the same root; at most 2000
  entries.
- **Scan** (`POST /api/v1/scans` with `local`) takes paths relative to one
  root. Each is resolved with every symbolic link followed
  (`filepath.EvalSymlinks`) and refused unless it is still inside that
  root and of the kind its field needs: a directory for Terraform,
  manifests and snapshots, a JSON file for a plan (a binary plan would
  need `terraform show`, which the page never runs), YAML for `darb.yaml`
  and JSON for a baseline. The scan then reads them exactly as
  `darb scan --root ROOT …` does, with the same size limits, read only.
- An error names the relative path, never the absolute one.

## AWS keys from the page

The New scan screen can take an access key ID, a secret access key, an
optional session token and a region instead of a profile. Any keys are
accepted, a root user's too; the page says whose they are.

- `POST /api/v1/aws/credentials` checks them with `sts:GetCallerIdentity`
  (30 seconds at most) before keeping them, and answers with the account
  and the ARN. A root user's keys get an information line (use a
  read-only IAM user or role instead); nothing is blocked. A live scan
  with these keys makes the same 31 read calls as any live scan, and
  assume-roles (`--aws-assume-role`) start from them.
- **Where they live:** in the server's memory, bound to this browser
  session, as a static credentials provider of the AWS SDK. When keys are
  used, the SDK reads no shared config or credentials file. They are
  never put in the environment, a file, `~/.aws`, a log, an error, an
  event or a report; the request body is not logged, and an AWS error is
  scrubbed of them before it is shown.
- **What comes back:** `GET /api/v1/aws/credentials` and the answers above
  return only `set`, the key ID's last four characters, the region, the
  account, the ARN and the minutes since last use. The keys themselves
  are never returned.
- **How long:** until Forget (`DELETE /api/v1/aws/credentials`), the
  server stopping, or 60 minutes without use, whichever comes first. The
  page clears the fields as soon as it sends them and keeps no copy in a
  JavaScript variable.
- **Residual risks:** Go strings cannot be wiped, so the keys stay in the
  process's memory until the garbage collector reuses it; anyone who can
  read this process's memory (an administrator, a debugger) can read
  them. darb does not check whether the keys can write, by decision:
  write permissions could only be found with calls beyond the read set,
  so the only warning is for a root user's keys. Prefer short-lived
  keys (a session token) for a read-only role.

## The other commands from the page

Each one calls the function its command calls; there is no second path.

- **Collect a snapshot** (`POST /api/v1/snapshots`, after the page asks
  for confirmation): `darb collect-snapshot` into a new folder
  `darb-snapshot-<UTC time>` of `--out`, read only, with its progress on
  the scan's event stream. Without `--out` it is refused. A snapshot in
  `--out` can be scanned from the page only if `--out` is below an
  `--allow-dir` directory.
- **A fix as a patch** (`POST /api/v1/fixes/{fingerprint}/patch`): the
  diff `darb remediate` makes, to read first. **Copy** writes the diff and
  the patched files into a new folder of `--out`; **Apply** writes them to
  the scanned files under `remediate --write`'s conditions (a fix it
  accepts, the files in a clean git work tree, and only for a scan of
  local files), after you confirm with the patch's hash. `aws.sh` exports
  are unchanged.
- **Rules** (`GET /api/v1/rules`), **Environment** (`GET /api/v1/doctor`,
  `darb doctor`'s checks, never a value), **Reports** (`GET
  /api/v1/report`: HTML, Markdown, JSON, SARIF, JUnit, and the graph as
  DOT or JSON, made in memory and served as a download), **History**
  (`GET /api/v1/history`: this server's last 20 scans, to switch to and to
  compare with the one before through the `--baseline` rule).

## Exported fixes

`internal/export` builds a fix's files in memory and runs nothing; the
server writes them, only into `--out` and only when you confirm.

- `plan.md`: the data the fix is built on (source, label, collection time
  and how it is known), the finding, both verifications, the changes, the
  steps, what is left to do by hand, and an **Undo** block: per step, last
  first, the command that puts `before/`'s document back.
- `aws.sh`, only for a fix verified on both levels (on level 1 for a live
  scan, labelled "verified in darb's model only") with no TODO: the same
  header, `set -euo pipefail`, a check that `aws`, `jq` and `diff` exist
  (it stops before any step otherwise), `PROFILE` and `REGION` (names),
  then each step: its read command as a comment, `darb_check
  before/<file> <read command>` (the account's document and `before/`'s,
  each put in one form by `jq` into a variable: a failed read or `jq`, an
  empty or `null` document, or a difference stops the script), then `aws iam put-<kind>-policy` (or, with the revoke
  confirmation, `delete-<kind>-policy`).
- `before/NN-<kind>-<owner>-<policy>.json`: the document as darb read it;
  `policies/…`: the new one. File names keep only `[a-z0-9-]` of a name.

Today the script covers the inline policies of roles, users and groups,
the changes darb patches and verifies on a snapshot or live account. Any
other change (a managed policy version, a trust, bucket, key, secret or
parameter policy, a Terraform or Kubernetes file) gets `plan.md` only,
with what to do by hand. A fix not verified on both levels gets no
`aws.sh` either: `plan.md` lists each of its policies as a step by hand,
with why.

The dialog ("Preview & export fix") shows, before anything is written:

- what the files are built on: a snapshot or a live scan, its label, and
  when the data was collected and how that is known. A snapshot records
  no collection time yet: darb gives its `manifest.json`'s modification
  time and says so. A live scan's time is when it started;
- a warning for a live scan's fix (verified in darb's model only) and for
  a revoke;
- the steps apart: those `aws.sh` runs (**command**) and those `plan.md`
  leaves to you (**by hand**). A fix with no command step is `plan.md`
  alone: the dialog and `plan.md` then name neither `aws.sh` nor
  `before/`;
- for a revoke, nothing more until you confirm it: then the files are
  built with the deletes;
- every file whole, left to right; then the confirmations, the folder it
  goes into and until when the preview can be written.

"Write the files" stays disabled until every confirmation is ticked. It
writes the preview once, into `--out`'s new folder
`darb-fix-<fingerprint>-<time>`, and shows that folder and its files. An
expired preview (10 minutes) is previewed again.

Each preview you write is a new folder: opening the dialog again for the
same fix and writing it again makes another folder beside the first, and
never changes or replaces it.

## The AI explanation

Optional, and off until Settings (`#/settings`) name a provider that is
ready:

- **Provider**: `anthropic` (its key, and a model, `claude-opus-5-5` by
  default) or `openai-compatible`: any server that speaks the Chat
  Completions API, given its API URL and a model. A model on this machine
  (Ollama, llama.cpp, vLLM, LM Studio, at `http://localhost:…`) needs no
  key, and its requests do not leave the machine.
- **Key**: kept in darb serve's memory only, for that provider and host
  (above). A key in `ANTHROPIC_API_KEY` or `DARB_LLM_API_KEY` when darb
  serve starts is used the same way and shown as such; "Forget the key"
  forgets it too, until darb serve starts again.
- **Replace identifiers with tokens** (on by default): account IDs, ARNs
  and names are sent as tokens such as `arn-0001` and put back in the
  answer here, as `--llm-redact-identifiers` does.
- **Test connection** sends a fixed request with no data from the report.

A finding's page has "Explain with AI", and the overview "AI summary".
**The summary sends the evidence of every finding of the report,
misconfigurations included** (rule, title, severity, score, resource),
as `darb scan --llm` does for its executive summary. Each opens a dialog
that shows the destination, the model, and the request exactly as it
would be sent, the whole payload, before anything is sent, and asks "I agree to send this to
<host>" once per session for each provider and host. The answer comes in
the page's language (English or Arabic), labelled with its model, above
darb's own explanation of the finding, which stays. A failure (timeout,
refusal, an answer off its schema) shows why, and nothing else.

There is no darb.yaml or flag for this in `darb serve`: the page holds the
settings, until darb serve stops.

## API

docs/API.md: the session, the status, the read API (findings, coverage,
paths, graph, fixes), live scans (sources, scans, cancel, the event
stream), remediation on demand, exports (preview, write) and the AI
explanation (settings, key, test, preview, send).
