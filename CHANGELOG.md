# Changelog

Changes that a consumer of darb's output must know about: the report
contract (`darb-report/v1`, `schemas/report.v1.schema.json`), the rule
catalog and exit codes. Release notes list every change; this file lists
these.

## v0.6.0 (2026-12-20)

Key management, authenticators and container isolation: eleven posture
rules, catalog 2.5.0 (31 rules), scenario 41, weighted scores for the
takeover rules, and an advisory NIST SP 800-190 column on the rules page.
Existing findings and fingerprints are unchanged. Five rules' scores can
rise (never fall) with the path weights; a scan can report the new findings,
which can raise its exit code under `--fail-on high`.

### Added

- `DARB-POST-018` (medium, high when not encrypted): crown-jewel data not
  encrypted with a customer managed KMS key (SSE-S3 or an AWS managed key).
- `DARB-POST-019` (medium): a crown-jewel bucket accepts requests without
  TLS (no Deny on `aws:SecureTransport` false).
- `DARB-POST-020` (medium, high when the account has RBAC): a long-lived
  service account token Secret.
- `DARB-POST-021` (high): a credential written in a pod spec's env (the
  value is never shown).
- `DARB-POST-022` (medium): an active access key unused for more than 90
  days at the credential report's time, or never used.
- `DARB-POST-023` (high): `hostPID` or `hostIPC`.
- `DARB-POST-024` (high, critical for the node's root, configuration,
  runtime socket or kubelet directory): a `hostPath` volume.
- `DARB-POST-025` (high): a dangerous added capability (SYS_ADMIN, ALL,
  SYS_MODULE, SYS_PTRACE, ...).
- `DARB-POST-026` (low): a container misses Restricted Pod Security
  Standard controls.
- `DARB-POST-027` (high): a service account reads every Secret of a
  namespace or the cluster.
- `DARB-POST-028` (critical): RBAC grants to `system:anonymous` or
  `system:unauthenticated`.
- A pod that leaves its container (privileged, a sensitive `hostPath`,
  SYS_ADMIN or ALL) reaches its node's role like a `hostNetwork` pod
  (`NODE_ROLE`), with a workload fix that removes what lets it out.

### Changed

- `DARB-POST-008` (1.3.0) and `DARB-POST-012` to `DARB-POST-015` (1.1.0)
  are weighted (SCORING.md 2.1): the path formula over the fewest-edge walk
  from the best entry, never below high 600. In the fixtures 35 scores rise,
  9 of them to critical; no exit code changes.
- The console's exit line counts the findings at or above `--fail-on`
  (it counted from the threshold down).

## v0.5.0 (2026-12-18)

Administrator takeover, host namespaces, data destruction and credential
hygiene: seven posture rules and one edge kind, catalog 2.4.0 (20 rules),
and scenario 40. Additive: existing findings, fingerprints, scores and exit
codes are unchanged; a scan can report the new findings, which can raise
its exit code under `--fail-on high`.

### Added

- `DARB-POST-011` (high): a workload uses the node's network namespace
  (`hostNetwork: true`).
- `DARB-POST-012` (high): a service account is bound cluster-wide to every
  verb on every resource (cluster-admin).
- `DARB-POST-013` (high): an entry point reaches an AWS administrator, an
  IAM role or user allowing `*` on `*` with no condition, Deny or boundary.
- `DARB-POST-014` (high, medium when only an unknown grants it): an entry
  point can delete crown-jewel data (`s3:DeleteObject`,
  `secretsmanager:DeleteSecret`, `ssm:DeleteParameter`), through the new
  edge kind `CAN_DESTROY`, which is never on a path.
- `DARB-POST-015` (high): an IAM identity is a Kubernetes cluster
  administrator (`system:masters`, `AmazonEKSClusterAdminPolicy`, or a group
  bound to cluster-admin).
- `DARB-POST-016` (high, critical for the root): console password without
  MFA, from the credential report.
- `DARB-POST-017` (medium): an active access key older than 90 days at the
  credential report's generation time.

### Changed

- An unknown Deny (a managed policy missing from the snapshot) no longer
  removes an administrator: it is taken as denying nothing, the worst case
  (DESIGN.md 6.2). This can only raise a path's score to the takeover floor.

## v0.4.0 (2026-12-14)

"Where is the problem" for every rule, a risk matrix of the paths, and an
advisory NIST SP 800-53 mapping on the rules page. Additive only: the
findings, fingerprints, scores and exit codes are unchanged, and
`darb-report/v1` keeps its shape (the new `where` fields are optional).

### Added

- Every rule states `where` (additive, optional): `DARB-PATH-002` and
  `DARB-PATH-003` as `DARB-PATH-001` does, and `DARB-POST-002` to
  `DARB-POST-010` with `where.settings`: each setting that causes the
  finding, its value now and the value the rule passes with, the line that
  writes it (`http_tokens` in the launch template, the four account
  settings, `restrict_public_buckets` in its block; a Terraform plan value
  has no line and says none), or the documented default a setting took
  when no file writes it, and the change as that line in HCL or as the
  YAML to add under the kind's pod spec. A Kubernetes field has no line of
  its own in darb's inputs: the card names where the object is defined.
  `where.rbac` names the grants that give a mounted token its permissions
  (`DARB-POST-004`); `where.reach` the entry points that reach a broad
  grant (`DARB-POST-008`), whose statements mark their `Resource` or
  `Principal` line and say which one is too broad (`scope`). For a
  resource read from an account: the Console page and read-only AWS CLI
  or kubectl commands; the root user's active key (`DARB-POST-009`) with
  its creation and last-use dates.
- `darb serve`: the "Where is the problem" card for all thirteen rules,
  in English and Arabic, in the style of `DARB-POST-001`'s: one sentence
  saying what is wrong, the setting now and wanted, where it is written,
  and only the line or block to add.
- `darb serve`: a risk matrix of the paths on the overview (and of one
  path in its technical details): likelihood across, impact up, both the
  engine's own factors, over the severity bands drawn exactly
  (score = likelihood × impact ÷ 1000; critical from 700, high from 450,
  medium from 250, low from 100). A path raised to high because it takes
  over an administrator is ringed and says so.
- `darb serve`: the rules page maps each rule to NIST SP 800-53 Rev. 5
  controls, marked "Advisory mapping": a guide, not a compliance
  assessment, and in no report.

- `darb-report/v1`: an optional `where` on a finding (additive; no other
  field, fingerprint or score changes). It says where the problem is
  written, as far as the inputs say: the resource and its policy's kind
  (`trust`, `identity`, `resource`, `rbac`), the statements that cause it
  (index, Sid, the statement as IAM JSON, the lines that cause it and
  their patterns, or the condition key it lacks, and the file and lines of
  a Terraform statement block or `jsonencode` element when the files say;
  for a condition block of a data `aws_iam_policy_document`, the change as
  that block in HCL, its `variable` kept as written), for a resource read
  from an account the AWS Console page and a read-only AWS CLI command,
  the made-up subject the rule tested, and the change (before and after,
  what it keeps, whether darb evaluated it again). `DARB-POST-001` states
  it first.
- `darb serve`: a finding with `where` shows a "Where is the problem" card
  (who can do what and why, in one sentence, then the statement as it is)
  and the change after it, in HCL for Terraform, in the simple view, in English and
  Arabic (account IDs masked).
- `DARB-PATH-001` states `where` too (additive, optional): `start`, how
  the attacker starts (the entry's reason), `exposures`, the Service or
  Ingress that exposes the first workload and where it is defined (or the
  read-only kubectl command that shows it), and `steps`, each edge of the
  path, a derived read drawn as the read, the decrypt and the key that
  protects the data. A step has the actions it grants, its granting
  statements (each with its policy and kind, and its file and lines, the
  policy's own block, `default` for a documented default written in no
  file, or for an account the Console page and read-only commands), where
  a Kubernetes object is defined, and `cut`: the change the fix makes to it
  and who uses the principal that loses it. The serve card says where the
  attacker starts and what data they reach, then each step and where it
  is written; the step the fix cuts shows only the statement or lines to
  add (the whole patch folded) and what may break. In the simple view the
  cheapest fix and the alternative move into the technical details; the
  preview and apply buttons stay in sight.
- `darb serve`: every command and statement on the "Where is the problem"
  cards has a copy button that copies the full values (account IDs
  included) and says so; the page still shows them masked.
- Terraform: the statements of a role's inline policies, of
  `aws_iam_role_policy`, `aws_iam_policy`, a bucket policy, a key policy
  and a secret's policy keep where each is written, as a role's trust
  already did (the findings, fingerprints and scores are unchanged).

### Fixed

- `darb serve`: the cards under "Technical details" touched its edges and
  each other; they have a margin and a gap.

- An absolute input path (`C:\...` on Windows, `/...` elsewhere) works
  with the default root `.` (#71). `--terraform`, `--plan` and the paths
  of `darb scan PATH...` were joined to the root (`.\C:\...`) and not
  found; `remediate` then failed its check on the patched files. Input
  paths are now named once, when the scan loads them, and everything after
  (the report, `remediate`, `--write`, `darb serve`'s fixes) reads the same
  names:
  - An absolute path under the root is its path relative to the root: the
    report, `remediate`'s verifications and patch, and what `--write`
    writes are those of the relative path, byte for byte (input paths,
    locations, digests, fingerprints). This also applies to `--k8s` and
    `--aws-snapshot`, whose report named such a path's files by the
    absolute path before.
  - Outside the root: a Terraform directory, or a directory of
    `darb scan PATH...`, is read where it is, as one named by `../`; a
    plan stays confined to the root ("outside the scan root"); `--k8s` and
    `--aws-snapshot` are read as given, as before.
  - Relative paths are unchanged.

### Documentation

- README: the darb serve screenshots show the redesigned interface, the
  "Where is the problem" card and the risk matrix (synthetic data).

## v0.3.0 (2026-12-13)

Everything since `v0.2.0` (2026-12-07): bring your own model (phase 9,
#63, #64, #65, #68 and #69), the web interface that runs every command
and the new reports (phase 10, #72), the fixes found while testing them,
and #66, #67 and #70 (dependencies, CI, a flaky test). Rule catalog `2.3.0`
(unchanged); report schema `darb-report/v1` (unchanged); exit codes
unchanged.

### Upgrade notes

- `darb-report/v1` JSON, SARIF and JUnit are byte for byte what they
  were; digests and exit codes are unchanged, so suppressions and
  baselines keep matching.
- **The HTML and Markdown reports, and the darb serve page, show AWS
  account IDs masked** (`XXXX…3333`, the last four digits). JSON, SARIF,
  JUnit and the console keep the whole ID: read one of them to match an
  account.
- The console report's layout changed (below). Scripts that read it
  should read `--format json`.
- `darb serve --allow-dir` defaults to the current directory: the page
  can scan local files below the directory darb serve starts in.
- The LLM is still off unless `--llm` names a provider; darb.yaml never
  turns it on by itself.

### New: bring your own model

- `--llm openai-compatible` explains findings with any server that speaks
  the Chat Completions API: a hosted provider over https, or a model on
  this machine (Ollama, llama.cpp, vLLM, LM Studio) over http. It needs
  `--llm-base-url` and `--llm-model`; there is no default model. Its key
  is read from `DARB_LLM_API_KEY`, and a model whose host is literally
  `127.0.0.1`, `localhost` or `::1` needs none. Any other host must use
  https.
- `--llm-key-env NAME` names the environment variable that holds the key,
  for either provider. The key is never a flag, and an `AWS_` variable is
  refused.
- darb.yaml has an `llm:` section (`provider`, `model`, `base_url`,
  `key_env`, `redact_identifiers`). It applies only when `--llm` names the
  same provider: darb.yaml never turns the LLM on by itself. A field named
  `key`, `api_key` or `token` there is refused.
- Before anything is sent, `scan` and `explain` print on standard error
  where the redacted evidence goes, and whether it stays on this machine.
- `darb doctor --llm P [--config darb.yaml]` shows the provider, host and
  model, and whether the key is set (never its value).
- `--llm-lang ar|en` (default `en`) asks for the explanation in Arabic or
  English, for either provider. Technical names (rule IDs, ARNs, resource
  and policy names, actions, tokens) stay exactly as they are. The
  evidence sent is the same in both languages.
- An answer's bidi embedding, override and isolate controls (U+202A to
  U+202E, U+2066 to U+2069) are removed, like other control characters,
  so an answer cannot change how an ARN or a name is displayed.
- Answers are checked against the answer schema: exactly `summary`,
  `attack` and `fix`, all strings. Anything else falls back to the
  template with a note. This now applies to `--llm anthropic` too.
- `darb serve` has a Settings page for the AI explanation: provider, API
  URL, model, key, and whether identifiers are replaced with tokens. The
  key is kept in darb serve's memory only. It is never written to disk,
  never logged and never sent back to the page, which sees only its last
  four characters. It is bound to its provider and host: changing either
  forgets it. A key in `ANTHROPIC_API_KEY` or `DARB_LLM_API_KEY` when
  darb serve starts is used the same way. "Test connection" sends a fixed
  request with no report data.
- "Explain with AI" on a finding and "AI summary" on the overview open a
  dialog that shows exactly what will be sent, after redaction and
  tokens, where it goes, and whether it leaves this machine. Nothing is
  sent until you tick your consent, once per session for each provider
  and host. The server enforces that consent too, and a preview can be
  sent only once, within 10 minutes. The explanation is shown as text,
  labelled as AI-generated with its model, beside darb's own results,
  which it never changes.

### New: the web interface runs every command, and reports are easier to read

- `darb serve --allow-dir DIR` (repeatable; default the current
  directory) lets the page scan local files below DIR. The page also
  takes AWS keys (kept in memory for the session), assume-roles, `--fixes`
  and a baseline; collects a snapshot into `--out`; copies or applies a
  fix's patch; shows the rules and `doctor`'s checks; downloads every
  report format and the access graph; keeps this server's scan history
  and compares a scan with the one before. New API routes: docs/API.md.
- The page opens on a summary in plain words, with a switch to the
  technical view that it remembers, a glossary, and empty and error
  states that say what to do next.
- `--lang en|ar` writes the HTML and Markdown reports in English (the
  default) or Arabic, right to left. The HTML report has a new first page
  (summary, indicators, severity table, first actions), a findings table,
  and prints on A4 with page numbers. The Markdown report starts with
  tables.
- The console report has a header, tables (findings by severity, the
  findings, the coverage gaps), each path as a tree, and a last line with
  the exit code and its reason. `--no-color` (and `NO_COLOR`) turn the
  colours off; there are none unless the output is a terminal.
  `--verbose` prints every evidence line and every gap.
- **The report contract does not change:** `darb-report/v1` JSON, SARIF
  and JUnit are byte for byte what they were. Scripts that read the
  console text should read `--format json` instead; the
  `[SEVERITY SCORE] RULE` heading of each finding is kept.
- AWS keys can be typed into the New scan screen instead of naming a
  profile: an access key ID, a secret access key, an optional session
  token and a region. They are checked with `sts:GetCallerIdentity`, kept
  in darb serve's memory for this browser session only, never written to
  disk and never sent back to the page; a root user's keys get a warning
  (docs/SERVE.md, "AWS keys from the page").
- The 13 rules' titles and rationales are in Arabic too, from one source:
  the page, the Rules page, the Arabic reports and the Arabic template
  explanation read them there. A report still holds the English titles.
- A finding without an explanation gets the template one on its page, in
  English or Arabic; the template is now written in Arabic for
  `--llm-lang ar` and when a model's answer falls back to it.
- A finding's page offers the whole access graph as Graphviz DOT or JSON,
  as `darb graph` writes it.

### Fixed

Found while testing v0.3.0 before the release.

- darb serve, the screens (8 defects): "null" written into New scan and
  the patch dialog; the summary's "What to do now" quoted a policy's
  English text instead of the change and its target; the Arabic severity
  words differed from the reports'; a new tag style restyled the findings
  filter buttons; doctor's "absent" and "skipped" statuses and the AI
  line's reason were codes, not words; pages and links lacked spacing and
  the "Fix" links did not look like buttons; an edge's `->` was shown
  as is, not `→`; the browser's request for `/favicon.ico` got a 404.
- darb serve: the Rules page read the base severities as if out of 10, so
  every posture rule showed as critical; Compare and Export on the
  Findings page were still disabled "Coming soon" buttons; "Path" and
  "Cut" had translated explanations that were shown nowhere.
- The "AI summary" dialog showed the same lines as a finding's, while the
  summary sends the evidence of every finding of the report, attack paths
  and misconfigurations alike. It now says so first, with how many.
- The Arabic HTML report drew each "entry → jewel" right to left
  ("jewel ← entry"). The report's data was right: only the display, in
  Arabic, was wrong. The Arabic Markdown report had the same problem on
  GitHub; each such pair now sits inside a left-to-right isolate (GitHub
  shows its "bidirectional Unicode text" notice on those lines; this is
  intended, see SECURITY.md).
- The Arabic HTML report drew a fix's patch (a unified diff) right to
  left, with each line mirrored. It now reads left to right.
- About 40 labels of a finding's details in the Arabic HTML and Markdown
  reports were English (the fix, the alternative, the evidence, the
  verification, the coverage notes, the diagram's node types). They are
  Arabic now; the English reports say what they said.
- The console's evidence: the first three lines of a finding, unless
  `--verbose`; the Markdown report's gaps table sits with the other
  tables; a path finding's steps are a tree.

### Security

- Account IDs are masked wherever people read them: the HTML and Markdown
  reports (`XXXX…` and the last four digits, everywhere in the file) and
  everything the darb serve page writes on screen. A test fails if the
  page writes text that has not been masked. The page's input fields keep
  what you type and its copy buttons copy the whole value. The AI
  request replaces account IDs and other identifiers with tokens by
  default; with "replace identifiers with tokens" off, it sends them
  whole, and its dialog says so.
- `golang.org/x/net` is v0.64.0, which fixes GO-2026-7051 (excessive CPU
  use in IDNA processing); with it, `golang.org/x/sys` v0.50.0,
  `golang.org/x/term` v0.48.0 and `golang.org/x/text` v0.44.0. v0.64.0 is
  younger than the two-week rule, so it has an exception that ends on
  2026-12-22 (SECURITY.md).
- The Claude provider (`--llm anthropic`) no longer follows HTTP
  redirects. Go's HTTP client re-sends custom headers to a redirect's
  target, even on another host, so a redirect from the API address would
  have sent the `X-Api-Key` header (and, for a 307 or 308, the prepared
  evidence) to that target. The likelihood was low: the address is fixed
  to `api.anthropic.com`, which would itself have had to redirect. A
  redirect is now refused before anything reaches its target, and the
  explanation falls back to the template with a note. Every provider
  shares this rule.

### Documentation

- docs/THREAT_MODEL.md said that misconfigurations are never sent to the
  LLM. The executive summary has always carried their evidence (rule,
  title, severity, score, resource), and `darb explain FINGERPRINT` sends
  one finding of any kind. The row now says so; the behaviour is
  unchanged.
- The AI explanation of `darb serve` is documented in docs/SERVE.md and
  docs/API.md, darb.yaml's `llm` section in docs/CONFIG.md.

### Known limitations

- `darb scan --terraform` with an absolute Windows path (for example
  `C:\work\infra`) fails: the path is joined to the root `.` and not
  found. A relative path works. Open, not fixed in this release (#71).
- In the Arabic interface and the Arabic reports, the engine's own text
  is still English: a finding's evidence, what decides it, and a fix's
  description and TODO (#60). The labels around it, the rule titles and
  the template explanation are Arabic.
- `aws.sh` still has commands for the inline policies of roles, users
  and groups only; every other change is a step by hand in `plan.md`.

## v0.2.0 (2026-12-07)

Everything since `v0.1.0` (2026-12-05): PRs #38 to #61 and the release
documentation. Rule catalog `2.3.0` (unchanged); report schema
`darb-report/v1` (unchanged); exit codes unchanged.

### Upgrade notes

- `darb scan`'s report, its digests and its exit codes are unchanged:
  suppressions and baselines keep matching.
- `darb remediate` and `darb scan --fixes` now name other AWS commands for
  a user's or group's inline policy and for an account's resource
  policies (**Fixed**, below). Anything that matched the old text needs
  updating.
- `darb serve` is new. Its live scans make `darb scan --live-aws`'s
  read-only calls ([docs/PERMISSIONS.md](docs/PERMISSIONS.md)); it writes
  nothing except a fix you export into `--out`.

### New: `darb serve`

A local web interface over the same engine
([docs/SERVE.md](docs/SERVE.md), its security design and threat model).

- **The server**: `127.0.0.1` only, opened through a one-time link that
  the browser reads from a launch file (never on a command line). Every
  API call needs the session cookie and the `X-Darb-Session` header; a
  strict Content-Security-Policy; every file the page loads is embedded
  (the fonts Cairo and JetBrains Mono, SIL Open Font License 1.1,
  unmodified), so it works offline. In an interactive terminal, Enter
  prints a new link; the unused one before it stops working.
- **The data**: `--snapshot DIR`, scanned once at start as `darb scan
  --aws-snapshot DIR` scans it; and **live scans** started from the page
  by names only: AWS profiles (from the config file; the credentials file
  is not read), regions (`--aws-region R` adds some) and kubeconfig
  contexts. A live scan is read only, one at a time and cancellable; its
  phases, services, progress, log lines and paths stream to the page
  (server-sent events), and any text that holds a secret is withheld.
- **The screens**, in Arabic (right to left) and English, dark and light,
  names and paths always left to right:
  - the overview: the live scan, the attack paths, critical findings,
    changes that close the paths and coverage gaps, the path map, the most
    dangerous paths and the chosen path's fix;
  - the findings: a severity filter, the coverage and its gaps, search
    and sort, and a page per finding (its path, the cheapest fix step by
    step, the alternative, the evidence);
  - the fixes: every distinct change once, the decisions first, with the
    paths each closes or decides.
- **Remediation on demand**: a path's plans, patch and both verifications,
  as `darb remediate` gives them. On a live scan a fix is verified in
  darb's model only. Nothing is written or run.
- **Exported fixes**: with `--out DIR` (it must exist, be a directory, not
  be inside the snapshot and, on Linux and macOS, be writable by its owner
  only: exit 2 otherwise), "Preview & export fix" shows the data the fix
  is built on and when it was collected, the steps with commands apart
  from those by hand, and every file whole: `plan.md`, `aws.sh` (for the
  inline policies of roles, users and groups), `before/` and `policies/`.
  After you confirm (and confirm a revoke, or a live scan's model-only
  verification), it writes them once, within 10 minutes, into a new
  folder; nothing is overwritten. `aws.sh` compares the account's document
  with `before/` before each step and stops if it differs, if a read
  fails, or if `aws`, `jq` or `diff` is missing. darb runs nothing.
- **The API**, version 1 ([docs/API.md](docs/API.md)): session, status,
  findings, coverage, paths, graph, fixes, remediation, export preview and
  write, sources, scans, cancel, events. Its JSON reuses the report's
  structures.
- **Exit codes**: 2 for a bad argument (`--out` included), 4 when the
  server cannot start (a port in use); a snapshot that cannot be scanned
  gives `darb scan`'s code.
- The live collectors take an optional progress callback; the report, its
  digests and its JSON are the same with and without it.

### Build

- The release's `tar.gz` archives are reproducible;
  [docs/RELEASING.md](docs/RELEASING.md) says how to rebuild a release at
  its tag and compare it with the published archives.

### Fixed

These change `darb remediate` and `darb scan --fixes` output.

- **A user's or group's inline policy** (snapshot or live account) was
  given `aws iam put-role-policy --role-name …` (or `delete-role-policy`).
  It is now given `put-user-policy --user-name …` or
  `put-group-policy --group-name …` (or the matching `delete-…-policy`).
  Level 2 looked for it among the snapshot's roles only, so such a fix was
  never verified: it now patches the user's or group's entry.
- **A resource policy of an account** (a role's trust policy, a bucket,
  key, secret or parameter policy) was called "a managed policy of the
  account: create a new policy version by hand". Its TODO now says which
  policy it is and the API that replaces it (`update-assume-role-policy`,
  `put-bucket-policy`, `put-key-policy`, `put-resource-policy`).
- **Several inline policies in one snapshot file**: each change was
  written into its own copy of the file and the last one won, so level 2
  could reject a correct fix. The patch now holds every change in one copy.
- **A snapshot outside the scan root** (`--aws-snapshot /abs/dir` or
  `../dir`): level 2 could not patch it (a TODO "not in a snapshot of this
  input"). It is now copied and patched in the temporary directory; the
  snapshot itself is never changed.
- **Live data** (`--live-aws`, `--live-k8s` with `--fixes`): level 2
  collected the account or cluster again, unchanged, and rejected the fix.
  It no longer runs: the fix says "not run: a live scan has no files to
  patch and rescan; verified in darb's model only", and remediating makes
  no AWS or Kubernetes call.
- **A Kubernetes object read from a live cluster**: a change to it made the
  remediation fail. It is now a TODO naming the change to make in the
  cluster.
- **A bucket read from the account** (snapshot or live scan) whose fix
  turns on `RestrictPublicBuckets` was said to be "not defined in
  Terraform". Its TODO now says the bucket is read from the account and
  names the command (`aws s3api put-public-access-block --bucket …`,
  keeping its other three settings). A bucket of a Terraform plan keeps
  the old text.

### Known limitations

- In the Arabic interface, the engine's own text is English: a finding's
  explanation, its evidence, what decides it and a fix's TODO. darb writes
  that text once, for every output (#60).
- `aws.sh` has commands for the inline policies of roles, users and groups
  only. Every other change (a trust policy; a bucket, key, secret or
  parameter policy; a managed policy; a Kubernetes object) is a step by
  hand in `plan.md`, and an export with no command step is `plan.md`
  alone.

## v0.1.0 (2026-12-05)

Everything since `v0.1.0-rc.1` (2026-11-22): PRs #3 to #37. Rule catalog
`2.0.0` → `2.3.0`; report schema `darb-report/v1` (additive, one bound
widened).

### Upgrade notes

- **The AWS permissions changed.** IAM users are now entries, so the
  collector reads the credential report: `iam:GenerateCredentialReport`
  and `iam:GetCredentialReport` (and `iam:ListAccessKeys`;
  `iam:GetAccessKeyLastUsed` only when the report cannot be read).
  - `SecurityAudit` is enough: it grants every action darb calls,
    the report's included.
  - `ViewOnlyAccess` alone is **no longer enough**: it lacks both report
    calls. Without them each user's key state is a coverage gap, and every
    user is an entry at the worst case, `unconfirmed`.
  - The minimal custom policy and the reasons are in
    [docs/PERMISSIONS.md](docs/PERMISSIONS.md).
- Suppressions and baselines keep matching: fingerprints use the rule's
  major version, and no rule's major version changed. Scores, severities,
  statuses and exit codes do change (below).

### Read this first: scores, severities and exit codes change

A report from v0.1.0 is not comparable finding-for-finding with rc.1.
Fingerprints are stable (rule major versions are unchanged), so
`.darb-ignore.yaml` suppressions and baselines keep matching, but scores,
severities, statuses and exit codes move:

- **Administrator takeover is at least high (item 26).** A path that
  takes over an administrator (an unrestricted "any permission" principal
  or the root, a real role or user with `*` on `*` and no Deny or
  boundary, a cluster-admin subject, or a cluster-admin's legacy token)
  scores `max(formula, 450)`. Cluster takeover from a pod went from LOW
  233–235 to HIGH 450. More scans exit 1 under the default
  `--fail-on high`. SCORING.md §1.5.
- **Unclassified data stores are jewels (default `include`).** An
  untagged bucket, secret, SecureString or Kubernetes Secret is a jewel of
  class `unclassified` (400): paths to it are reported (at most medium on
  their own) and a note lists the stores. `crown_jewels.unclassified:
  ignore` restores the old behaviour.
- **Tag values map to classes (item 7).** `Restricted-PII` is pii,
  `HighlyConfidential` confidential; containment only raises a class,
  never lowers it (`Non-PII` stays pii). Some stores move up.
- **Legacy service account token Secrets are classified `secret` and
  reading one acts as the account (item 15).** A path to a cluster-admin
  token was INFO 84; it is now a real path (and, with item 26, high).
- **Attacker-chosen condition keys (item 2).** Keys the caller picks
  (`aws:SecureTransport`, `s3:TlsVersion`, `s3:signatureversion`,
  `s3:authType`, `aws:UserAgent`, `aws:Referer`, `s3:prefix`, ...) are
  resolved in the attacker's favour instead of UNKNOWN, so the near
  universal `DenyInsecureTransport` statement no longer makes every read
  `confirmed_unless_denied`. Statuses move to `confirmed`.
  - Keys the documentation does not settle are taken at the worst case:
    `aws:MultiFactorAuthPresent` for a role session (absent or false: the
    pages disagree) and `aws:CalledVia*` on a forward access session.
  - S3's decrypt through KMS carries `kms:ViaService =
    s3.<region>.amazonaws.com` and `kms:CallerAccount` = the principal's
    account, as the KMS guide documents. A key policy limited to them is
    evaluated, not left unknown.
- **Prefix grants read the bucket (item 39).** The caller chooses an
  object's key, so an Allow on `bucket/orders/*` is a read of the bucket's
  data, and a Deny on part of the prefix (`orders/2024/*`) does not stop it.
  These reads were `unconfirmed` ("the statement names only part of it");
  they are now `confirmed`. The decrypt must allow the same key: a KMS
  condition on another prefix, or on an object prefix with a Bucket Key, is
  no path. Conditions on the object itself (`s3:ExistingObjectTag`) and
  unresolved values stay `unconfirmed`.
- **S3 public access (item 12).** `RestrictPublicBuckets`, not
  `BlockPublicPolicy`, is what stops a public policy in place; it applies
  only to a policy that is public by S3's definition, and it also stops
  other accounts. `DARB-POST-008` is high for a public bucket even with
  `unclassified: ignore`, and medium when Block Public Access really stops
  the anonymous caller (was high).
- **Service-linked roles (item 33).** No IAM change reaches a role under
  `/aws-service-role/`; paths through one are gone.
- **Path listing (items 32, 18).** Shortest paths first; a pair with more
  than 100 paths or 10 edges is listed partially with a `paths-truncated`
  coverage **note** (not a gap: no finding is hidden, so it never makes the
  exit code 3; item 36); a finding is marked `paths_truncated` only when
  the paths it lists reach the cap. Both caps are set in darb.yaml: `paths.max_per_pair` (default 100)
  and `paths.max_depth` (default 10). The cut always covers every path. A same-account read granted by both an identity and a bucket policy
  is one side with two parts, not two separate sides.
- **Exit codes.** `scan --aws-snapshot DIR` without `manifest.json` is
  exit 2 (was 3). A scan whose live collection timed out keeps the partial
  result and exits 3.

### Report contract (`darb-report/v1`)

- `factors.blast_radius` maximum is 1500 (was 1000 in the schema; the
  formula always allowed 1500).
- New fields: `findings[].jewel_classified_by`; `findings[].likely_intended`
  (with `cut`); `findings[].paths_truncated_detail`; fix side `credential`
  in `fix[]`, `other_side_fix[]`, `alternative_fix_detail[]`.
- New entry reason `credential-leak` (an IAM user or the root with an
  active access key, exposure 700; the path starts `HOLDS_KEY`).
- New coverage notes and gap kinds: `intended-access-other-route`,
  `scan-time`, `Service account tokens by annotation`, `IAM users in
  Terraform`, a classification note, the `paths-truncated` note, the
  `timeout` gap.
- Report `inputs` list what was read (each directory with its digest),
  not the units of analysis.
- The evidence of a floored path names the administrator it takes over.
- New field `fix[].requires` (and in `other_side_fix[]`,
  `alternative_fix_detail[]`; item 41): a step that holds only together
  with removing the principal's rewrite of the same resource policy lists
  it, structured: `{remove: [actions], from, on, unknown}`. The console,
  markdown, HTML and SARIF say it in words ("only together with removing
  kms:PutKeyPolicy and kms:CreateGrant from <role> on <key> (unknown:
  resolve first)"). A step whose own change removes that rewrite (one
  statement granting both) shows none; a fix never shows one that no step
  of the same fix meets (item 42).
- **New field `edges` in every step** (`fix[]`, `other_side_fix[]`,
  `alternative_fix_detail[]`; item 43): a step is one change, at its cost
  once, and `edges` lists every edge of the finding it breaks when there
  are several (`edge` is the first). **The costs of a finding's `fix`
  steps always sum to its `cut_cost`** (they could exceed it: one change
  was a step per edge, each at its cost). A step's `policy` names the
  statement it changes (item 44): a revoke, the statement and every action
  it removes; a narrow, what it stops granting, on which resources or to
  which principals (an explicit Deny, the statement not edited), and what
  stays ("everything else kms:* grants stays (except ...)" for a
  wildcard); a public grant's narrow says RestrictPublicBuckets.
- **A rewrite's patch takes the rewrite away (item 45 review).** For the
  edge of a principal with a resource policy rewritten, `--fixes` denied
  the access itself in that resource's policy (`kms:Decrypt` in the key
  policy), which the principal could rewrite away; it now denies, or
  revokes, the Put*s (`kms:PutKeyPolicy`, `s3:PutBucketPolicy`, ...).
- **An identity-side Deny holds against its principal (item 45 review).**
  When two policies of a principal granted the narrowed access, the Deny
  went in one of them, and deleting that policy (`iam:DeleteRolePolicy`,
  which removes permissions and is no escalation) left the other granting;
  every granting policy now gets its own copy, or the change is a step by
  hand. A rewrite of the principal's own policies was already an
  escalation the same cut breaks; a test now proves it.
- **The same in every list (item 45):** `alternative_fix_detail` and
  `other_side_fix` list each change once too, and a statement that is a
  part of one side and the whole of another is one step. New field
  `findings[].alternative_cost`: the alternative's cost, the sum of its
  steps. A cut's list (`fix`, `alternative_fix_detail`) shows no
  `requires` another of its steps meets, which, the cut being complete, is
  every one; `other_side_fix` keeps them, each step being one side alone.

### Rule catalog `2.0.0` → `2.3.0`

- 2.1.0: the path rules reach unclassified data stores.
- 2.2.0: **`DARB-POST-009`** — the root user has an active access key
  (critical).
- 2.3.0: **`DARB-POST-010`** — the account's S3 Block Public Access is
  entirely off (medium; high when a bucket of the account has a public
  policy or ACL its own settings do not stop). `DARB-POST-008` 1.2.0
  counts the anonymous caller only through its edge to the resource.

### By area

#### Inputs and CLI
- A file named in a flag (`--config`, `--ignore`, `--baseline`,
  `--aws-snapshot`, and `--k8s` as `DIR` or `DIR=CLUSTER`, item 46) may be
  anywhere: an absolute path (with a drive letter on Windows) works, and a
  symlink to a snapshot bundle is followed (items 6, 13). Files darb finds
  itself stay confined to the root. A finding's location names a manifest
  by the path given.
- `darb version` of a build without release ldflags reads the Go build
  information (item 38): `go install ...@v0.1.0` prints `0.1.0`; `go build`
  in a checkout prints the VCS revision, with `-dirty` when modified.
- `darb scan [PATHS...]` and `darb graph [PATHS...]` detect Terraform,
  manifests and snapshots; every usage error prints a message (#3).
- A Kubernetes tree split across directories (`workloads/`, `rbac/`, ...)
  is read as one cluster: no false "not in the input" gaps (item 30).
- A manifest export with a Deployment, its ReplicaSets and Pods gives one
  entry, the top owner, as a live scan already did (item 17).

#### AWS evaluation
- KMS grants (collected and evaluated as resource-side allows, with their
  constraints) and S3 Object Ownership / ACLs (#4); a bucket ACL lists,
  it does not read; object ACLs are a stated gap.
- The AWS managed-policy snapshot holds 1622 policies (it held 3) (#8).
- IAM users with an active access key are entries; the credential report
  and access-key metadata are collected (item 4); deactivating a leaked
  key is a fix (item 21).
- New escalations, each an edge with its own fix:
  - users: `iam:CreateAccessKey` (a user with fewer than two keys),
    `iam:CreateLoginProfile` / `iam:UpdateLoginProfile`,
    `iam:AttachUserPolicy` / `iam:PutUserPolicy`, `iam:AddUserToGroup`,
    `iam:PutGroupPolicy` / `iam:AttachGroupPolicy`;
  - policy versions: `iam:CreatePolicyVersion` (the five-version limit is
    modelled: a policy at five versions cannot take a sixth) and
    `iam:SetDefaultPolicyVersion`;
  - boundaries: `iam:DeleteUserPermissionsBoundary` /
    `iam:DeleteRolePermissionsBoundary`;
  - resource policy rewrites: `s3:PutBucketPolicy`, `kms:PutKeyPolicy`,
    `kms:CreateGrant`;
  - service-linked roles are protected: no IAM change reaches a role
    under `/aws-service-role/` (item 33).
- Denies on a resource policy are fixed on the right side (item 28).
- S3 public access as above (item 12).
- Object keys are the attacker's choice (item 39): a read and its decrypt
  share one key, chosen to escape every Deny; the read's evidence says
  which objects it covers ("objects under `bucket/orders/`").

#### Kubernetes
- RBAC `bind` / `escalate` to cluster-admin are escalations (item 22).
- `DARB-POST-004` now counts a grant to a group the service account is in
  (`system:serviceaccounts`, `system:serviceaccounts:<ns>`), not only one
  naming the account (#14).
- Service account token Secrets (item 15), split trees (item 30), owned
  objects (item 17).

#### Remediation
- **Cuts change (items 40, 41).** A principal that may rewrite a jewel's
  bucket policy, secret or parameter resource policy, or key policy
  (`s3:PutBucketPolicy`, `secretsmanager:PutResourcePolicy`,
  `ssm:PutResourcePolicy`, `kms:PutKeyPolicy`, `kms:CreateGrant`) gets that
  rewrite as an edge even when it already has the access, and the cut must
  break it too. A secret or parameter it may rewrite but not read was no
  path at all; it is now a `DARB-PATH-002` through the rewrite. Before, a fix of only the
  direct access could be offered while the principal could write the grant
  back (with an unknown condition on the Put*), and a user with a leaked
  key and such rights had only its key as a cut and no alternative (the
  live case of item 37). One change of a policy statement is priced once
  in the cut.
- **Cuts are minimal, and only of this jewel (items 42, 43).** The cut
  breaks only the edges on a way from the entry to the finding's jewel
  (a fix listed edges to other jewels through a shared statement), and
  holds no change it does not need. Item 40 gave one change a single arc
  of the flow network, shared by its edges; that arc was a false path from
  one edge to another and could make the cut dearer than needed (scenario
  39: a key policy change, 8, instead of the statement granting both the
  read and the `s3:PutBucketPolicy`, 6). It affected the cut only: on
  every fixture the findings, scores, statuses and exit codes are the same
  with and without it. The cut is now complete and minimal (no change can
  go), not guaranteed to be the minimum when changes are shared before and
  after an escalation (SCORING.md §4.3); a brute-force comparison on small
  random graphs found no cheaper cut.
- What decides an unknown depends on where it comes from (item 29): a
  Terraform plan (`--plan`) or `-var-file` is suggested only for a value of
  a Terraform input; a user's key state says to collect the credential
  report; darb's own unknowns (an object key under a granted prefix, the
  name of compute an attacker creates, a bucket's region, a cluster's OIDC
  issuer) say what decides them. A live AWS policy no longer says `--plan`.
- Intended access protects only the workload's own route; other routes
  to an intended pair are reported (item 1, #6).
- A likely-intended read (a bucket policy naming the role) is dear, not
  uncuttable, and the report says how to declare it (item 9).
- The cut is computed on every state the entry reaches and verified; a
  cut that leaves a path is flagged as a darb bug (item 32).

#### Live collection
- A failed call no longer ends the collection; it is a gap (item 16).
- `--aws-call-timeout` bounds each HTTP attempt; new `--aws-max-attempts`
  and `--aws-timeout`; only transient errors are retried;
  `collect-snapshot --force` writes the bundle atomically (items 11, 16).

#### Performance
- Dominated escalations are not built: 10 admins × 500 roles from 57 s to
  1.4 s, with no change to any finding (item 25).

### Not in this release (known limits)

What darb v0.1.0 does **not** see. A clean result means "nothing found in
what is modelled", never "secure".

- **A drawn branch may stop at an intermediate node (item 47).** In the
  HTML path view, a cut edge off the drawn path (a merged escalation) is
  drawn with the edge from its target to the jewel only when there is one:
  a branch whose target reaches the jewel in more steps stops at that
  target. The fix and its edges are complete; the drawing is not.
- **AWS-only entry points are not analysed (item 11).** Public EC2
  instances, ALB / NLB, Lambda function URLs, API Gateway and ECS
  services are not entries. In an account without Kubernetes, paths start
  only from IAM users (leaked keys) and the anonymous caller; the rest is
  the posture rules.
- **SCPs and RCPs are not collected.** The evaluator applies them when
  present, but no collector reads AWS Organizations, so a path an SCP
  denies can be reported; that is why `confirmed_unless_denied` exists.
- **Pod creation that reaches the node's role is not modelled (item
  23).** A subject that may create pods could set `hostNetwork` or
  `privileged` and reach the node's IMDS; only existing workloads'
  `NODE_ROLE` edges are modelled.
- **Remediation on snapshots and live scans is mostly manual steps
  (items 5, 20, 31).** Patches are generated for Terraform; for a snapshot
  or a live scan the plan names the policy to change and the CLI to run
  by hand. There is no unified fix plan across findings (item 8).
- **NetworkPolicy and third-party admission controllers are not
  barriers.** NetworkPolicies are reported (`DARB-POST-007`), never used
  to cut a path; Kyverno, Gatekeeper and similar are not visible.
- The AWS SDK update (Dependabot #20, retry behaviour 2.1) is deferred to
  item 35, after v0.1.0; v0.1.0 ships the SDK the live test used.
- `aws:ResourceTag` from collected tags (item 34), after v0.1.0.
- Terraform IAM users and groups are not analysed (the `IAM users in
  Terraform` note names them); object ACLs are not collected; an IRSA
  trust patch is not generated (the plan names the trust to change).

### Detailed changes since v0.1.0-rc.1

#### Report contract (`darb-report/v1`)

- **`factors.blast_radius`: the schema's maximum is now 1500** (it was
  1000). SCORING.md §1.2 has always defined it as `1000 + 100 ×
  floor(log2 N)`, capped at 1500; the schema contradicted the formula, and
  a scan whose entry reaches two or more classified jewels produced a
  report the schema rejected (scenario 30). A reader that bounded the value
  at 1000 must accept up to 1500.
- New field `findings[].jewel_classified_by` (path findings): what
  classified the jewel (`tag:<key>`, `config:crown_jewels.explicit`,
  `heuristic:sa-token`, `heuristic:tagged-sensitive`,
  `default:unclassified`).
- New coverage notes: `intended-access-other-route`, `scan-time`,
  `Service account tokens by annotation`, `IAM users in Terraform`, and a
  `classification` note when an explicit or tag classification is kept
  over the `sa-token` heuristic.
- New entry reason `credential-leak` (an IAM user or the root with an
  active access key, exposure 700).
- **Item 21: the credential cut.** A credential-leak path now starts with
  the step `HOLDS_KEY <principal>` (the principal's access keys; not a hop,
  so no score changes), and deactivating the keys is a fix: new side
  `credential` in `fix[]`, `other_side_fix[]` and `alternative_fix_detail[]`
  (schema enum), cost 9 for a user, 1 for the root. The chosen cut of a
  root path is now the root's key (it had no fix); for a user the key is
  usually the alternative. `entry` and `fingerprint` are unchanged, so
  suppressions and baselines hold.

#### Live collection

- **A failed call no longer ends the collection** (item 16). A denied
  `GetAccountAuthorizationDetails` or `ListBuckets` used to cancel every
  other service and fail the whole run: `collect-snapshot` wrote nothing
  and `scan --live-aws` had no AWS data. Now the failure is a coverage gap,
  the rest is collected, and the exit code is 3 (incomplete), with the
  partial bundle written.
- **Behaviour change: `--aws-call-timeout` now bounds each HTTP attempt**
  (one page, one retry; default 30s). It used to bound a whole listing,
  with all its pages and retries, so a slow account failed at 30s. A value
  tuned for the old meaning is now much larger than it needs to be.
- New `--aws-max-attempts` (default 5, the first attempt included). Only
  throttling, 5xx, network errors and timed-out attempts are retried; an
  access-denied or validation error is a gap at once.
- New `--aws-timeout` (default 15m): the overall timeout of the AWS
  collection. On expiry the partial result is kept, and every call in
  flight or not yet made is a coverage gap of kind `timeout` (in the
  bundle's manifest: status `Timeout`, detail "did not complete before the
  collection's overall timeout expired" or "not made: …"). Exit 3, for
  `collect-snapshot` and `scan --live-aws` alike. Ctrl-C stays an error,
  with no result.
- `collect-snapshot` writes the bundle atomically: into
  `<out>.tmp-<random>`, `manifest.json` last, then renamed to `<out>`, so
  `<out>` is a complete bundle or nothing. New `--force` replaces an
  existing bundle; any other existing directory is still refused.

#### Exit codes

- `scan --aws-snapshot DIR` with no `manifest.json` in `DIR` (an unfinished
  bundle, or not one darb wrote) is a usage error: **exit 2**, with the
  reason. It was exit 3.

#### Kubernetes RBAC (item 22)

- The RBAC verbs `bind` and `escalate` are escalations: new edge subs
  `CAN_ESCALATE[rbac-bind]` and `CAN_ESCALATE[rbac-escalate]`, to the
  subject as an admin of the scope. A path through them has the step
  `CAN_ESCALATE <the subject>` (scenario 31). Binding a named ClusterRole
  other than `view` or `cluster-admin`, or binding Roles, is UNKNOWN.
- `DARB-POST-004` now also counts a grant to a group the service account is
  in (`system:serviceaccounts[:<ns>]`, `system:authenticated`); it counted
  only grants naming the account.
#### Likely-intended access (item 9)

- New field `findings[].likely_intended` (path findings): the pairs a bucket
  policy names by the principal's exact ARN (`principal`, `resource`,
  `evidence`, `declare`: the workloads whose `intended_access` entry would
  confirm it).
- **Behaviour change:** such a pair's read is dear to cut (each side + 90,
  never uncuttable: an inference, not a declaration), so the cut is the route
  into the principal when one is cheaper. Scenario 27's cut moved from the
  cross-account read (3) to the IRSA trust (7), the read its alternative
  (93). When the read is cut, `likely_intended[].cut` is true and the console
  says it removes access the bucket policy grants explicitly.

#### Classification (item 7)

- **Behaviour change:** a classification tag's value (and an explicit
  classification) is mapped to a known class by normalised containment
  before it is used: `Restricted-PII` is `pii` (900), not a class of its
  own at 600. `findings[].jewel_classification` holds the mapped class. A
  value classifies when it, or the class it maps to, is in
  `crown_jewels.tag_values`. New class `public` (100). New coverage note
  `Tag values mapped to classes`. Containment only raises: `public` and
  `internal` match only a whole value (`public`, `public data`; `internal`,
  `internal only`, `internal use`), so `NonPublic` or `Public-Assets` stay
  unclassified; a negation before a heavier class keeps it (`Non-PII` is
  `pii`).

#### Remediation fixes (item 28)

- A snapshot's bucket or key policy (`<ARN>#bucket-policy`,
  `<ARN>#key-policy`) is the resource's own policy: a resource-side Deny goes
  in it. It was taken for a managed policy, with a wrong "managed policy used
  by 1 principals" TODO (the KMS message of item 5).
- The Markdown report never prints an empty change (`- narrow: ``): a change
  with no generated edit says what to change by hand, or which side of which
  edge.

#### Path listing and cuts (items 32 and 18)

- **Behaviour change:** each pair's paths are listed shortest first, so at
  the cap of 100 the longest are dropped (a direct read was missed before,
  scenario 34). New `paths.max_per_pair` and `paths.max_depth` in darb.yaml.
- A `paths-truncated` coverage note per truncated pair (item 36: a note,
  not a gap, so it never makes the exit code 3; it was a gap before the
  live test showed 39 of them turning a small cluster's scan into exit 3),
  and new finding fields `paths_truncated_detail` (the caps and how to raise
  them; only when the finding's own listing reached the cap) and
  `cut_incomplete` (a cut that leaves a path: a darb bug, never expected).
- An edge granted by both the identity and the resource policy in one
  account is cut by changing both (one side of two parts, their sum, two
  steps); it was uncuttable.

#### Performance (item 25)

- Dominated escalations are no longer built: 10 administrators x 500 roles
  went from 57 s and 796 205 graph edges to 1.4 s and 32 505 edges. No
  finding, score, status, path or cut changes (checked on every golden and
  on 1000 random cases). The `graph` edge counts in reports are lower.

#### Service-linked roles (item 33)

- No `modify-policy`, `update-trust` or `boundary` escalation reaches a
  service-linked role (path `/aws-service-role/`): IAM refuses those changes
  (`UnmodifiableEntity`). Paths that went through one are gone.

#### Kubernetes manifests split across directories (item 30)

- The manifest directories of one cluster are read together: a tree split
  by kind (`workloads/`, `service-accounts/`, `rbac/`), which `darb scan
  DIR` detects as three inputs, now gives the result of `--k8s` on its
  root. Before, a Deployment whose service account was in another
  directory got a false "service account ... is not in the input" gap,
  its token mount was unknown (a path finding through it was unconfirmed)
  and its `DARB-POST-004` was missing. Each directory is still listed in
  `inputs` with its own digest. Directories of different clusters
  (`--k8s DIR=CLUSTER`) are still read apart.

#### Owned Kubernetes objects (item 17)

- A manifest scan attributes a ReplicaSet, Pod or Job to its controller
  owner when that owner is in the input, as a live scan already did: a
  `kubectl get -o yaml` export of a Deployment, its ReplicaSet and its
  Pods gives one entry, the Deployment. Before, each was an entry, so
  `DARB-PATH-*` and `DARB-POST-004` findings were duplicated for the
  ReplicaSet and every Pod. A Pod with no owner, or whose owner is not in
  the input, is still an entry.

#### S3 public access (item 12)

- The anonymous caller now gets a read edge to every bucket it can really
  read, jewel or not, so `DARB-POST-008` (rule 1.2.0) is **high** for a
  public bucket even with `crown_jewels.unclassified: ignore`. It counts
  the anonymous caller only through that edge: a public grant that
  `RestrictPublicBuckets` stops is **medium** (`reachable_from: none`),
  where it was high.
- `RestrictPublicBuckets` applies only to a public policy (S3's
  definition: a fixed `aws:SourceIp`, `aws:SourceVpce`, `aws:PrincipalOrgID`
  ... makes a policy non-public), and it also stops every other account,
  not only the anonymous caller. `BlockPublicPolicy` alone does not stop a
  public policy already in place.
- `IgnorePublicAcls` (bucket and account) and all four account settings
  are read. The normalized inventory shows `ignore_public_acls` when the
  input states it.
- New rule `DARB-POST-010`: the account's S3 Block Public Access is
  entirely off (medium; high when a bucket of the account has a public
  policy or ACL that its own settings do not stop).

#### Administrator takeover floor (item 26)

- **Scores change.** A path that takes over an administrator scores at
  least 450 (high): an "any permission" principal or the root with no
  boundary, a real role or user with `*` on `*` and no Deny or boundary
  (AdministratorAccess), a cluster-admin subject or one that escalated to
  that cluster-wide, or the legacy token of a cluster-admin service
  account. Before, the 400 weight of an entry inside the cluster kept such
  paths at low or medium (cluster takeover 233-235). The factors are
  unchanged; the finding's evidence names the administrator. More scans
  now exit 1 under the default `--fail-on high` (SCORING.md 1.5).

#### Rule catalog

- 2.2.0: `DARB-POST-009` (the root user has an active access key,
  critical).
- 2.3.0: `DARB-POST-010` (the account's S3 Block Public Access is off,
  medium or high); `DARB-POST-008` 1.2.0 (the anonymous caller counts as a
  reacher only through its edge to the resource).
