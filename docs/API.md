# darb serve API — v1

The API of `darb serve` (docs/SERVE.md), version 1. It serves the report of
one scan, made once when the server starts (`darb serve --snapshot DIR`
scans the bundle exactly as `darb scan --aws-snapshot DIR` does), from
memory. No route takes a path from the browser or starts a scan (live scans
come with v1 additions in a later PR, and are listed here when they do).

The JSON reuses the structures of `darb scan --format json`
(`pkg/schema`, `schemas/report.v1.schema.json`): a finding here is a
finding there, field for field.

## Every request

- Only from `127.0.0.1:<port>` or `localhost:<port>` (`Host`), with a
  session: the cookie `darb_session_<port>` **and** the header
  `X-Darb-Session` (docs/SERVE.md). Without them: `401`.
- Errors are JSON: `{"error": "…"}`.
- No scan loaded (the server started without `--snapshot`): the data routes
  answer `404` with `{"error": "no scan loaded: start darb serve --snapshot DIR"}`.

## Routes

### `POST /api/v1/session`

`{"token": "<launch token>"}` → the session cookie, and
`{"session": "<header secret>"}`. The launch token works once. Needs this
server's `Origin` and `Content-Type: application/json`.

### `GET /api/v1/status`

```json
{"version": "0.2.0", "commit": "…", "rule_catalog": "2.3.0", "scan": {…} }
```

`scan` is the report's `summary` (findings, by severity, …), or `null`
when no scan is loaded.

### `GET /api/v1/findings`

```json
{"summary": {…}, "findings": [ <finding>, … ]}
```

Every finding (path and posture), in the report's order: score, then rule,
entry, jewel and resource. The same findings, order, scores and severities
as `darb scan --format json` on the same input.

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
  data). `cut` is the hop's mark: `cut` (the fix changes it) or `resolve`.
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
            "remediation_status": "…"}, …]}
```

The fix of every path finding, in the order of `/paths`, in its finding's
field names. Read only: previewing a patch and applying it come with a
later PR.
