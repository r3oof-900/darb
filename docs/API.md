# darb serve API — v1

The API of `darb serve` (docs/SERVE.md), version 1. It serves the report of
one scan from memory: the snapshot scanned when the server starts
(`darb serve --snapshot DIR` scans the bundle exactly as `darb scan
--aws-snapshot DIR` does), then the last live scan that succeeded. A live
scan is started from the page by **names** the server read from your
configuration files (an AWS profile, regions, kubeconfig contexts): no route
takes a path, a credential or free text from the browser.

The JSON reuses the structures of `darb scan --format json`
(`pkg/schema`, `schemas/report.v1.schema.json`): a finding here is a
finding there, field for field.

## Every request

- Only from `127.0.0.1:<port>` or `localhost:<port>` (`Host`), with a
  session: the cookie `darb_session_<port>` **and** the header
  `X-Darb-Session` (docs/SERVE.md). Without them: `401`.
- Errors are JSON: `{"error": "…"}`.
- No scan loaded (no `--snapshot`, and no live scan has succeeded yet): the
  data routes answer `404` with `{"error": "no scan loaded: …"}`.

## Routes

### `POST /api/v1/session`

`{"token": "<launch token>"}` → the session cookie, and
`{"session": "<header secret>"}`. The launch token works once. Needs this
server's `Origin` and `Content-Type: application/json`.

### `GET /api/v1/status`

```json
{"version": "0.3.0", "commit": "…", "rule_catalog": "2.3.0", "scan": {…},
 "coverage_gaps": 0, "loaded_at": "2026-12-06T10:00:00Z",
 "live_scans": true, "live_scan": {"id": "…", "state": "running"},
 "export_dir": "/home/you/darb-fixes"}
```

`scan` is the loaded report's `summary` (findings, by severity, …), or
`null` when no scan is loaded; `coverage_gaps` is the number of its
`coverage.gaps` (what the scan could not read), or `null`. `loaded_at`
is when this server loaded the report (UTC, RFC 3339: the end of the
`--snapshot` scan or of the live scan), or `null`. `live_scan` is the last live scan
(`running`, `done`, `failed` or `cancelled`), or `null`: a page that
reloads finds a running scan again. `export_dir` is `darb serve --out`'s
directory (resolved), or `null` when exports are off.

### `GET /api/v1/findings`

```json
{"summary": {…}, "findings": [ <finding>, … ],
 "lanes": {"<fingerprint>": ["entry", "identity", "access", "jewel"], …}}
```

Every finding (path and posture), in the report's order: score, then rule,
entry, jewel and resource. The same findings, order, scores and severities
as `darb scan --format json` on the same input. `lanes` gives each path
finding's nodes their lanes, in path order (its entry, then each hop's
target), as `/graph?path=` draws that path: the page marks each name with
its lane's icon.

### `GET /api/v1/coverage`

```json
{"collected": 33, "gaps": [{"kind": "…", "source": "…", "file": "…", "line": 0,
  "address": "…", "detail": "…"}, …], "notes": [{"kind": "…", "subject": "…", "detail": "…"}, …]}
```

The loaded report's `coverage`, as the JSON report has it: what was
collected, the gaps (what the scan could not read: a finding that depends
on it may be missing) and the notes (what darb does not model). `gaps`
and `notes` are always lists.

### `GET /api/v1/paths?limit=N&cursor=C`

```json
{"paths": [ <finding>, … ], "total": 123, "next_cursor": "…"}
```

The path findings, most severe first (severity, then score; the report's
order on a tie), a page at a time. A path is identified by its finding's
`fingerprint`.

- `limit`: 1 or more, default 50; more than 200 is lowered to 200.
- `cursor`: the `next_cursor` of the previous page; absent on the last
  page. Anything else: `400`.

### `GET /api/v1/graph?path=<fingerprint>` or `?top=N`

The nodes and edges of one path, or of the N most severe (1–50, in the
order of `/paths`). Never the whole graph.

```json
{
  "paths": ["<fingerprint>", …],
  "nodes": [{"id": "<identity>", "kind": "aws:iam:role", "lane": "identity"}, …],
  "edges": [{"from": "…", "to": "…", "kind": "CAN_READ", "cut": "cut", "part": true,
             "intended": "declared", "paths": ["<fingerprint>"]}, …]
}
```

- `lane`: where a node sits: `entry` (a path's first node), `jewel` (its
  last), `identity` (an IAM role or user, a Kubernetes service account or
  RBAC subject, a principal darb derives), else `access` (a key, a
  credential, another resource). A node on several drawn paths takes the
  most telling lane: jewel, entry, identity, access.
- An edge is a hop of the finding (`hops`); `part` marks the edges a
  derived read stands for (the read, the decrypt, the key protecting the
  data), unless the edge is also a hop of a drawn path (the page draws a
  part thinner). `cut` is the hop's mark: `cut` (the fix changes it) or `resolve`.
- `intended`: `declared` when `darb.yaml` declares the access
  (`intended_access`), `likely` when the finding names it likely intended
  (`likely_intended`).
- Each node and edge appears once; `paths` lists the drawn paths an edge is
  on.
- Exactly one of `path` and `top`; `top` outside 1–50: `400`. A fingerprint
  that is no path finding: `404`.

### `GET /api/v1/fixes`

```json
{"fixes": [{"fingerprint": "…", "rule": "…", "severity": "…", "score": 0,
            "entry": "…", "jewel": "…", "chokepoints": […], "cut_cost": 0,
            "fix": […], "other_side_fix": […], "alternative_fix": […],
            "alternative_fix_detail": […], "alternative_cost": 0,
            "remediation_status": "…"}, …],
 "summary": {"paths": 8, "changes": 3, "cost": 12, "closed": 4,
             "decisions": 2, "decided": 4, "no_fix": 0}}
```

`summary` is what the fixes do together. A change (narrow, revoke) is
counted once however many fixes hold it (`changes`, and its cost in
`cost`); `closed` counts the paths whose fix is changes only. A decision
(a `resolve` step) closes nothing: decided intended, the path goes;
decided not, it is confirmed and needs a change. So `decisions` counts the
distinct decisions and `decided` the paths whose fix holds one, never
among `closed`; `no_fix` counts the paths with no fix within the
constraints.

The fix of every path finding, in the order of `/paths`, in its finding's
field names.

### `GET /api/v1/fixes/{fingerprint}/remediation`

```json
{"fingerprint": "…",
 "remediation": {"fixes": [{"fix_strategy": "root-cause", "changes": […],
                            "verified_in_memory": true,
                            "verified_on_patched_files": true,
                            "reasons": […], "diff": "…", "todo": […],
                            "policies": [{"id": "…", "note": "…", "document": "…"}]}],
                 "note": "…", "pending": […], "missing": […]}}
```

The remediation of one path finding of the report served, computed on
demand, as `darb scan --fixes` states it (`remediation` in the report
schema): `darb remediate`'s plans, the patch and both verifications.
Nothing is written and nothing is run; the patch is text.

- On a snapshot, level 2 runs on a temporary copy of the inputs (the
  snapshot itself is never changed).
- On a live scan there are no files: level 2 does not run, and each fix
  says `verified_on_patched_files: false` with the reason "not run: a live
  scan has no files to patch and rescan; verified in darb's model only".
  Remediating calls neither AWS nor the cluster.
- A finding is remediated once per scan loaded; the first call may take
  seconds, one at a time.
- `404`: no scan loaded, no path finding with exactly this fingerprint (a
  posture finding, a prefix), or a report with no scan behind it.
  `500`: the remediation failed; the page gets a fixed message, the
  server's log the error.

### `POST /api/v1/fixes/{fingerprint}/export/preview`

```json
{"fix": 0, "allow_revoke": false}
```

```json
{"fingerprint": "…", "fix": 0, "needs_revoke": false,
 "hash": "…", "expires_at": "2026-12-07T09:35:07Z",
 "source": {"live": false, "label": {"code": "snapshot", "dir": "…"},
            "collected_at": "2026-11-29T17:25:05Z", "note": {"code": "collected_from_mtime"}},
 "model_only": false, "revokes": true, "scripted": true,
 "commands": [{"code": "replace_inline_policy", "kind": "user", "principal": "reports",
               "policy": "inline", "account": "111122223333"}],
 "manual": [],
 "files": [{"path": "plan.md", "content": "…"}, {"path": "aws.sh", "content": "…"}, …],
 "out_dir": "/home/you/darb-fixes"}
```

Builds the files of fix `fix` (its index in `remediation.fixes`) of one
path finding, as `internal/export` writes them (docs/SERVE.md, "Exported
fixes"), and keeps them in memory to write. Nothing is written or run.

- `source`: what the files are built on, in codes the page words in its
  language (the files themselves say it in English). `label` is
  `{"code": "snapshot", "dir"}` or `{"code": "live_scan", "profile",
  "regions", "contexts"}` (names). `collected_at` is UTC, or `null`.
  `note.code` says how that time is known: `collected_from_mtime` (the
  snapshot records none: its `manifest.json`'s modification time),
  `live_scan_started`, or `collected_unknown`.
  `model_only`: a live scan's fix, verified in darb's model only.
- `commands`: the steps `aws.sh` runs; `manual`: those `plan.md` leaves to
  you. `scripted` is false when there is no `aws.sh`. A step is a code and
  its values, which the page words in its language (`plan.md` and `aws.sh`
  say them in English):
  - `replace_inline_policy` or `delete_inline_policy`: `kind` (`role`,
    `user`, `group`), `principal`, `policy`, `account`; in `manual`, also
    `why` there is no command: `not_verified_in_model`,
    `not_verified_on_snapshot` or `steps_not_written`;
  - `todo`: `text`, what is left to do by hand in the engine's words
    (English), shown as they are.
- `revokes`: the fix removes a grant (a revoke or a policy deleted).
  Without `allow_revoke: true` the answer says `needs_revoke: true` and
  holds no files and no `hash`: ask again with it.
- `hash`: the SHA-256 of the finding, the fix and every file; the preview
  can be written once, until `expires_at` (10 minutes). The server keeps
  at most 20 previews (the oldest goes first); one over 5 MiB of files is
  refused (`413`).
- `409`: exports are off (no `--out`). `404`: no path finding with this
  fingerprint, or no such fix. `422`: the fix changes nothing to export.
  `500`: the export failed; the page gets a fixed message.

### `POST /api/v1/exports`

```json
{"hash": "…", "ack_data": true, "ack_model_only": false, "ack_revoke": true}
```

```json
{"fingerprint": "…", "dir": "/home/you/darb-fixes/darb-fix-066b0cf623e5-20261207T092507Z",
 "files": ["plan.md", "aws.sh", "before/01-user-reports-inline.json", "policies/01-user-reports-inline.json"]}
```

Writes a preview, by its hash, into a new directory of `--out`
(`201`). The request names no path. `ack_data` (the files were read and
their data's time is known) is always needed, `ack_model_only` for a live
scan's fix and `ack_revoke` for a fix that removes a grant (`400`
otherwise, and the preview stays). Written, the preview is gone: `404`
for one written already, expired or never made. The directory is
`darb-fix-<fingerprint, 12 characters>-<UTC time>` (`-2`, `-3`, … when it
exists); nothing is overwritten. `409` without `--out`.

The server never runs a fix: it writes files, and you run them.

## Live scans

A live scan is the scan of `darb scan --live-aws --aws-profile P
--aws-region R… --live-k8s C… --format json`, through the same flags,
defaults and pipeline, **read only**. The server resolves the credentials
through the AWS SDK's standard chain and client-go: no credential reaches
the browser. When it succeeds, its report is the one `/findings`, `/paths`,
`/graph` and `/fixes` serve; nothing is written to disk.

### `GET /api/v1/sources`

```json
{"aws_profiles": ["default", "audit"], "k8s_contexts": ["kind-a"], "regions": ["us-east-1"]}
```

Names only, read when asked:

- `aws_profiles`: `default`, always (its credentials may be in the
  credentials file or the environment; the AWS SDK resolves them as usual),
  then the `[profile NAME]` sections of the AWS config file
  (`AWS_CONFIG_FILE`, else `~/.aws/config`), in the file's order. **The
  credentials file is not read**, so another profile defined only there is
  not listed.
- `k8s_contexts`: the contexts of the kubeconfig (`$KUBECONFIG`, then
  `~/.kube/config`), sorted; nothing of their users or clusters.
- `regions`: the `region` values of the config file's profiles,
  `AWS_REGION`, `AWS_DEFAULT_REGION`, and each `darb serve --aws-region R`
  (repeatable; a value that is not a region is a usage error at start),
  sorted. There is no built-in list of every region: when this list is
  empty, add a region in one of these three places.
- A name with a space, a control character or `=` is left out (it could
  not be passed to `--live-k8s CONTEXT[=CLUSTER]`).

### `POST /api/v1/scans`

```json
{"aws_profile": "audit", "regions": ["us-east-1"], "k8s_contexts": ["kind-a"]}
```

- Every name must be one of `/sources` (read again for this request), at
  most once, at most 64 of each; regions need a profile; something must be
  scanned. Otherwise `400`, and an unknown field is `400` too. No path and
  no free text are accepted.
- An empty `regions` scans the profile's own region (as `darb scan` does);
  an empty `aws_profile` scans the contexts only.
- One scan at a time: while one runs, `409` with
  `{"error": "…", "id": "<the running scan>"}`.
- `202` with `{"id": "<32 hex>", "events": "/api/v1/scans/<id>/events"}`.

### `POST /api/v1/scans/{id}/cancel`

Cancels the running scan through its context (its AWS and Kubernetes calls
stop). `202` with `{"state": "cancelling"}`; the stream then ends with an
`error` event whose `cancelled` is `true`. `409` once the scan has ended,
`404` for another id. Stopping the server cancels a running scan too.

### `GET /api/v1/scans/{id}/events`

A `text/event-stream` (server-sent events) of the scan, read with `fetch`
(EventSource cannot send the session header). It replays the scan's events
from its start, then follows them, and ends after `done` or `error`; it
can be read again after the scan has ended (until the next scan starts).

```
event: phase
data: {"phase":"collect"}
```

| Event | Data |
|---|---|
| `phase` | `{"phase"}`: `connect`, `collect`, `analyze`, `report`, in that order |
| `service_started` | `{"source", "service", "region"}`: `aws-live` or `k8s-live`; `iam`, `s3`, `kms`, `eks`, `secretsmanager`, `ssm`, `kubernetes`; the region, or the context's cluster |
| `service_done` | `{"source", "service", "region", "failed"}`: the service ended; `failed`: some of its calls failed (coverage gaps in the report) |
| `progress` | `{"calls", "failed", "services", "services_done"}`: counts so far |
| `log` | `{"level", "code", …}`: `ok`, `warn` or `crit`, and a code with its values (below) |
| `path_found` | `{"id", "severity", "score", "title", "entry", "jewel"}`: each path finding, most severe first; `id` is the fingerprint `/paths` and `/graph?path=` use |
| `done` | `{"id", "summary", "paths"}`: the report is loaded |
| `error` | `{"id", "code", "detail", "cancelled"}`: the scan ended without a report (`scan_cancelled`, or `scan_failed` and its error in `detail`); the one loaded before stays |

A log line is a code and its values, never a sentence: the page says it in
the reader's language. Only text no code can say, an AWS SDK error, is sent,
in `detail`.

| `code` | Level | Values |
|---|---|---|
| `service_done` | `ok` | `service`, `region` |
| `service_failed_calls` | `warn` | `service`, `region`: done, with failed calls (coverage gaps) |
| `call_failed` | `warn` | `service`, `region`, `api`, `detail` (the error) |
| `scan_cancelled` | `warn` | |
| `scan_failed` | `crit` | `detail` (the error) |
| `logs_dropped` | `warn` | `count` (lines not kept), `kept` |

- A comment (`: heartbeat`) is sent after 15 s without an event. Each
  write has a 10 s deadline: a reader that does not take a message in that
  time is dropped (reconnecting replays).
- **A slow reader:** the scan never waits for the browser. `progress` is
  one slot: a reader that falls behind gets the latest counts, not a
  backlog. `phase`, `service_started`, `service_done`, `path_found`, `done`
  and `error` are all kept and none is ever dropped. `log` lines are kept up to 1000; past
  that they are counted, and one last line says how many were not kept.
- **Secrets:** a `detail` (an AWS SDK error included) goes through
  `internal/redact`; when it holds a secret, it says
  `this message was withheld: it held a secret (<formats>)` and nothing
  else of the text, not even the name the secret was assigned to.

## The AI explanation

Settings, key and consent of the AI explanation (docs/SERVE.md, "The AI
explanation"). An error here is `{"error": "…", "code": "…"}`; the page
words the code in its language:

| `code` | Meaning |
|---|---|
| `llm_off` | this server has no AI explanation |
| `llm_not_ready` | the settings are incomplete: no API URL or model for `openai-compatible`, or no key for a host that is not this machine |
| `llm_bad_settings` | `400`: the settings cannot be used (the message never repeats the URL) |
| `llm_bad_key` | `400`: the key is empty, over 4096 characters, or has spaces or control characters |
| `llm_consent_required` | `409`: no consent of this session for the preview's provider and host |
| `llm_settings_changed` | `409`: the provider or host changed since the preview |
| `llm_no_preview` | `404`: no preview with this id for this session (expired, sent, never made) |
| `llm_no_finding` | `404`: no finding has this fingerprint |

### `GET /api/v1/llm`

```json
{"available": true, "providers": ["anthropic", "openai-compatible"],
 "settings": {"provider": "openai-compatible", "base_url": "http://localhost:11434/v1",
              "model": "llama3.1", "redact_identifiers": true},
 "default_model": "claude-opus-5-5", "host": "localhost:11434", "local": true,
 "ready": true, "key": {"set": false}}
```

`host` is where requests go, `local` whether it is this machine;
`not_ready` is the code of why `ready` is false. `key` never holds the key:
`{"set": true, "source": "page", "last4": "…"}` (no `last4` for a key
shorter than 12), or `{"set": true, "source": "env", "env_name":
"ANTHROPIC_API_KEY"}`. Every route below answers with this body, except
where it says otherwise.

### `POST /api/v1/llm/settings`

`{"provider", "base_url", "model", "redact_identifiers"}`, all four.
`base_url` is empty for `anthropic`; for `openai-compatible` it is
`https://…`, or `http://…` when the host is literally `127.0.0.1`,
`localhost` or `::1`, with no user, query or fragment (empty: saved, not
ready). A change of provider or host forgets the page's key and every
session's consent.

### `POST /api/v1/llm/key`, `DELETE /api/v1/llm/key`

`{"key": "…"}` keeps the key in memory for the current provider and host.
`DELETE` forgets it, and the key read from the environment at start.

### `POST /api/v1/llm/test`

`{}` → `{"ok": true, "model": "…"}`, or `{"ok": false, "model": "…",
"reason": "…"}` (the provider's error, redacted, without the key). Sends a
fixed request with no report data; 30 s at most. `409` with a code when
the settings are not ready.

### `POST /api/v1/llm/previews`

```json
{"kind": "finding", "fingerprint": "…", "lang": "ar"}
```

```json
{"id": "…", "provider": "openai-compatible", "host": "localhost:11434", "local": true,
 "model": "llama3.1", "consented": false, "redacted_identifiers": true,
 "payload": "{\"kind\":\"finding\",\"findings\":[…]}"}
```

Prepares the request of one finding (`kind: finding`, its full
fingerprint) or of the summary (`kind: summary`, every finding) in `en` or
`ar`, and keeps it: `payload` is the evidence exactly as it would be sent
(redacted, identifiers as tokens when `redacted_identifiers`). Nothing is
sent. `consented`: this session agreed to send to this provider and host
already. A preview can be sent once, by the session that made it, within
10 minutes; at most 20 are kept. `409` with a code when the settings are
not ready.

### `POST /api/v1/llm/explanations`

```json
{"id": "…", "consent": true}
```

```json
{"ai_generated": true, "model": "llama3.1", "summary": "…", "attack": "…", "fix": "…"}
```

Sends a preview, if this session consents to its provider and host
(`consent: true` here records it, for this session, until the provider or
host changes) and the settings still send there. Tokens are put back in
the answer. On a failure (timeout, refusal, an answer off its schema):
`{"ai_generated": false, "note": "…"}`, `200`. The answer may take up to
2 minutes (retries included).

## Local files, AWS keys and the other commands

These routes are behind the same session, Host, Origin and JSON checks as
every other route (docs/SERVE.md).

### `POST /api/v1/scans`: the new fields

```json
{"local": {"root": 0, "terraform": ["infra/tf"], "k8s": ["infra/k8s"], "plans": ["plan.json"],
           "snapshots": [], "config": "darb.yaml", "baseline": "previous.json"},
 "aws_keys": true, "regions": ["us-east-1"],
 "aws_assume_roles": ["arn:aws:iam::111122223333:role/audit"], "aws_external_id": "…",
 "fixes": true}
```

- `local`: paths relative to the `root`-th `--allow-dir` directory
  (`darb scan --root ROOT --terraform … --k8s … --plan … --aws-snapshot …
  --config … --baseline …`). Each must resolve, links followed, inside
  that root and be of its kind (a directory; a JSON plan; YAML config;
  JSON baseline), or `400`. A config or a baseline alone scans nothing.
- `aws_keys: true` scans with this session's keys (below) instead of
  `aws_profile`; `409` `aws_keys_unset` when there are none (or they
  expired). Without `regions`, the keys' region is scanned.
- `aws_assume_roles`: role ARNs (at most 64), assumed from the profile or
  the keys, as `--aws-assume-role`; `aws_external_id` as
  `--aws-external-id`.
- `fixes`: `--fixes`.

### `GET /api/v1/fs?root=N&path=P`

```json
{"roots": ["infra"], "root": 0, "path": "tf",
 "entries": [{"name": "modules", "kind": "dir"}, {"name": "plan.json", "kind": "json"}],
 "truncated": false}
```

`roots` are the allowed directories' base names (never an absolute path).
`kind` is `dir`, `json` or `yaml`; other files, hidden entries and links
that leave the root are left out; at most 2000 entries (`truncated`).
`400` for a path outside the root or not a directory.

### `POST`, `GET`, `DELETE /api/v1/aws/credentials`

```json
{"access_key_id": "AKIA…", "secret_access_key": "…", "session_token": "…", "region": "us-east-1"}
```

```json
{"set": true, "key_id_last4": "WXYZ", "region": "us-east-1", "account": "111122223333",
 "arn": "arn:aws:iam::111122223333:user/audit", "idle_minutes": 0}
```

`POST` checks the keys with `sts:GetCallerIdentity`, keeps them for this
session, and answers as above (`root: true` for a root user). `400`
`aws_keys_bad` for a malformed field, `400` `aws_keys_rejected` when AWS
refuses them (the message never holds the keys). `GET` answers the same
body, or `{"set": false, "idle_minutes": 0}`; `DELETE` forgets them. The
keys are forgotten after 60 minutes unused and when the server stops; no
answer ever holds the secret or the token.

### `GET /api/v1/rules`

`{"catalog": "2.3.0", "rules": [{"id", "version", "kind", "title",
"rationale", "title_ar", "rationale_ar", "base", "attack_techniques"}]}`:
`darb rules list`, with each rule's title and rationale in Arabic from the
same catalog. The page takes every rule title from here.

### `GET /api/v1/doctor?probe_aws=PROFILE&probe_k8s=CONTEXT`

`{"checks": [{"name", "status", "detail"}], "llm": {"ready", "provider",
"host", "model", "local", "why"}, "aws_keys": bool, "allowed_dirs": N,
"exports": bool}`: `darb doctor`'s checks (a probe names one of
`/sources`; `400` otherwise). No value of a secret, a key or a variable
is ever shown; a detail may name a configuration file.

### `GET /api/v1/report?format=F&lang=L`

The served report as a download (`Content-Disposition: attachment`),
made in memory by the same writer as `darb scan --format F`: `html`,
`markdown`, `json`, `sarif`, `junit`, or the access graph as `dot` or
`graph` (JSON, `darb graph`). `lang` (`en`, `ar`) applies to `html` and
`markdown`. `404` `no_report` when no report is served, `400` `bad_format` or `bad_lang`.

### `GET /api/v1/history`, `POST /api/v1/history/{id}/select`, `GET /api/v1/history/{id}/compare`

`{"scans": [{"id", "label", "at", "summary", "current"}]}`: this
server's last 20 reports (the snapshot at start, then each successful
scan). `select` serves that one again. `compare` answers `{"id", "with",
"new", "unchanged", "resolved"}` against the scan before it, by the
`--baseline` rule (a suppressed finding counts as still there); `404` `no_scan`
when there is none before it.

### `POST /api/v1/fixes/{fingerprint}/patch`, `…/patch/copy`, `…/patch/apply`

`patch` answers `{"diff", "paths", "accepted", "refused", "hash",
"can_copy"}`: the diff `darb remediate` makes for the finding.
`copy` and `apply` take `{"hash": "<from patch>", "confirm": true}`; the
hash binds the confirmation to the diff that was read (`409`
`patch_changed` when it no longer does; `404` `no_fix`, `422` `no_patch`
when there is no patch to make). `copy` writes
`fix.diff` and the patched files into a new folder of `--out` (`409`
`exports_off` without it) and answers `{"dir", "files"}`. `apply`
writes the patched files over the scanned ones under `remediate
--write`'s conditions (a fix it accepts, a clean git work tree, a scan of
local files only) and answers `{"written": [...]}`; otherwise `409`
`write_refused` with the reason.

### `POST /api/v1/snapshots`

```json
{"aws_profile": "audit", "regions": ["us-east-1"], "aws_assume_roles": [], "confirm": true}
```

`darb collect-snapshot` (or `"aws_keys": true` instead of a profile) into
a new folder `darb-snapshot-<UTC time>` of `--out`; `400`
`confirm_required` without `confirm`, `409` `exports_off` without
`--out`. It takes the scan slot (`409` while a scan runs) and answers
`202` like a scan; its events end with `collected` (accounts, calls,
failed calls, folder).

### `GET /api/v1/findings/{fingerprint}/explanation?lang=L`

`{"summary", "attack", "fix", "ai_generated": false, "note"}`: the
template explanation of one finding of the served report, written by the
same function as `darb explain FINGERPRINT` without `--llm`, in `en` (the
default) or `ar`. The served report does not change. `404` `no_finding`
or `no_report`, `400` `bad_lang`.
