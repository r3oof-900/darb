# darb — Threat model of the tool itself

Scope: the `darb` binary, its inputs and outputs, its CI/release pipeline. Method:
assets → trust boundaries → threats (STRIDE) → controls. Each control names where
it is enforced; "Phase N" means the control lands in that phase.

## 1. Assets

| Asset | Why it matters |
|---|---|
| Cloud credentials (AWS profile / role sessions), kube credentials and EKS tokens | read access to the whole estate |
| Scan results (reports, graph exports, baselines) | **a ranked map of how to breach the environment**; as sensitive as credentials |
| User inputs (Terraform, manifests, snapshots) | may embed secrets; must never be modified by a scan |
| LLM API key and LLM-bound evidence | data leaves the machine only via this path (unless the model is on this machine) |
| Release artefacts (binaries, image, Homebrew formula) | supply-chain target |

## 2. Trust boundaries

1. **Input files** — untrusted (may come from a PR by an outsider in CI).
2. **Cloud / Kubernetes APIs** — authenticated, but returned data (names, tags,
   annotations, policy text) is attacker-influenceable.
3. **Output sinks** — terminal, files, CI annotations (SARIF), browsers (HTML).
4. **LLM provider** — third party (Anthropic, or any OpenAI-compatible server), or a model on this machine; opt-in only.
5. **Build/CI pipeline** — third-party actions and Go modules.

## 3. Threats and controls

### Spoofing
| Threat | Control |
|---|---|
| MITM against cloud/K8s APIs | TLS verification on; `--insecure` loud warning + recorded in report (Phase 6) |
| PATH hijack of `terraform` when converting a plan file | `exec.LookPath` (refuses cwd-relative results since Go 1.19) or explicit `--terraform-bin`; argument slice, no shell (Phase 3) |

### Tampering
| Threat | Control |
|---|---|
| Scan modifies user inputs (the old tool's auto-fix overwrote its own vulnerable sample) | scan is read-only; remediation writes to a separate dir or prints a diff; `--write` refuses a dirty git tree without `--force`; fixtures copied to tmp in tests; CI `git diff --exit-code -- tests/fixtures` |
| Output path traversal (`--output ../../etc/x`, archive-style names) | `internal/safeio` cleans and confines output paths; refuses to overwrite inputs (Phase 3) |
| Symlink in an input tree pointing outside the scan root | symlinks not followed outside the root (Phase 3); a path the user names in a flag (`--config`, `--ignore`, `--baseline`, `--aws-snapshot`) is the user's choice and may be anywhere (item 6), still a regular file within the size limit |
| Malicious dependency / action | `go.sum` committed, `GOFLAGS=-mod=readonly`, Dependabot, `govulncheck`, actions pinned by commit SHA (Phase 1) |
| Release tampering | `.goreleaser.yaml` + `release.yml` (Phase 7): reproducible builds (`-trimpath`, no build ID, commit time as file time; CI builds every change twice and requires identical archives), an SPDX SBOM per archive (syft), `checksums.txt` signed keylessly with cosign (a Sigstore bundle bound to the release workflow's identity), and SLSA build provenance (GitHub artifact attestations). Releases are drafts until a maintainer publishes them. Verification commands are in the README |

### Repudiation
| Threat | Control |
|---|---|
| Disputed result ("the tool said it was fine") | reports carry tool version, rule-catalog version, input digests, coverage, assumptions, insecure flags; deterministic output allows re-verification |
| Silent suppression | suppressions require reason, owner, expiry; expired ones re-fire and are listed |

### Information disclosure
| Threat | Control |
|---|---|
| Secrets from inputs reaching logs | everything the CLI writes to standard error passes through the redactor (`internal/redact`, 48 value formats plus secret-named keys); a redacting `slog` handler exists for any future structured log; tokens never logged. *Correction (Phase 7):* earlier versions of this table said the handler existed from Phase 2; `internal/redact` was a stub until Phase 7 and the CLI wrote errors unredacted. Both are now implemented and tested (`TestStderrIsRedacted`, `TestHandler`) |
| Reports leaking via world-readable files | output files created with mode `0600` (Phase 4) |
| Evidence sent to an LLM | off by default (`--llm anthropic` or `--llm openai-compatible`); darb.yaml's `llm` section never turns it on (it may come with the code scanned) and refuses a key field. The key is read from an environment variable only: `ANTHROPIC_API_KEY`, `DARB_LLM_API_KEY`, or the one `--llm-key-env` names (not `AWS_…`); never a flag, never printed or reported. Before sending, the CLI prints the destination host and whether it is this machine. Structured fields of the report only (`llm.Evidence`: rule, title, severity, score, status, entry, jewel, resource, path, undecided, cheapest fix, defaults), never a file of the input; every string through the secret redactor (48 formats, false-positive corpus); `--llm-redact-identifiers` replaces account IDs, ARNs and names by tokens restored locally, one mapping per report. `scan --llm` explains path findings one by one; a misconfiguration is not sent on its own, but its evidence (rule, title, severity, score, resource) is part of the executive summary's, and `darb explain FINGERPRINT` sends one finding of any kind. *Correction (v0.3.0):* earlier versions of this row said misconfigurations were never sent; the executive summary has always carried them. Residual risk: without `--llm-redact-identifiers`, resource names and account IDs reach the provider |
| The LLM key in `darb serve` | sent once by the page and kept in the process's memory only: never written, logged or returned (the page sees its last four characters); bound to the provider and host it was entered for (a change forgets it); scrubbed from any provider error shown; gone when darb serve stops (docs/SERVE.md). Residual risk: a process that can read darb serve's memory can read it, as it could read the environment |
| Evidence sent from `darb serve` without informed consent | the page shows the request exactly as it goes (the whole payload: for "AI summary", the evidence of every finding, misconfigurations included), its host and whether it is this machine, and the server sends a preview only with the session's consent for that provider and host, asked again after any change; a preview is sent once, within 10 minutes (docs/SERVE.md) |
| A redirect from the LLM API sends the key or the evidence to another host | redirects are never followed (`llmhttp.NoRedirects`, both providers): the request fails and the template text is used, with a note. Fixed in v0.3.0; before it, Go's HTTP client followed redirects and re-sent custom headers, `x-api-key` included, to the target, even on another host (and the evidence, for a 307 or 308). Low likelihood: it needs the provider's own endpoint, or a man in the middle of TLS, to answer with a redirect |
| A model reached over plain HTTP | `https://` only, except a host that is literally `127.0.0.1`, `localhost` or `::1` (a model on this machine); a URL with a user, query or fragment is refused, and no error repeats the URL |
| Unexpected network egress | the tool talks only to the cloud APIs being read and the explicitly enabled LLM provider (its host printed before sending, or shown in darb serve's dialog); no telemetry, no update checks |
| Supply chain of the LLM provider | no SDK: `internal/llm/claude` speaks the Messages API and `internal/llm/openaicompat` the Chat Completions API, both over `net/http` (standard library only, through `internal/llm/llmhttp`). The Anthropic SDK and its 15 indirect modules (OpenTelemetry, `tidwall/*`, `invopop/jsonschema`, `standard-webhooks`, a release-candidate `yaml/v4`) were removed in Phase 7, so nothing extra is linked into the binary for `--llm` |

### Denial of service
| Threat | Control |
|---|---|
| Huge files, YAML alias bombs ("billion laughs"), deep nesting | per-file size cap, nesting-depth cap, alias-expansion limits, regular files only (Phase 3) |
| Path explosion in large graphs | bounded depth, per-pair path cap, reachability + min-cut instead of exhaustive enumeration, context timeouts (Phase 4) |
| API throttling storms | adaptive retry, bounded concurrency per service (Phase 6) |

### Elevation of privilege / injection
| Threat | Control |
|---|---|
| XSS in the HTML report via resource names/tags | `html/template` auto-escaping, data as escaped JSON, strict CSP with hashed inline assets, test with `<script>` names (Phase 7) |
| Terminal escape-sequence injection via names in console output | control characters stripped from every untrusted string before printing (Phase 4) |
| Markdown/SARIF injection into CI annotations | untrusted strings escaped per format (Phase 4) |
| Prompt injection via resource names into the LLM | LLM output is explanation only: it is stored beside the verdict, score and fix and never read back by the engine; the system prompt states that evidence is data; the answer must match a JSON schema (exactly `summary`, `attack` and `fix`, all strings; anything else is refused), each part ≤ 4000 characters, control characters and bidi embedding, override and isolate characters (U+202A–U+202E, U+2066–U+2069) removed so an answer cannot change how an ARN or a command is displayed, HTML-escaped (`darb serve` shows it as text), and labelled "AI-generated explanation" in every format; any failure (timeout, refusal, cap, invalid JSON) falls back to template text with a note. Residual risk: an injected name can make the *explanation* wrong or misleading; the label and the engine's own fields beside it are the mitigation |
| Code execution through templates | no `text/template` for HTML; Terraform function whitelist only; no `unsafe`; no `os/exec` except the plan conversion (enforced by `internal/archtest`) |
| Overly broad live-scan permissions | documented minimal read-only policy (`docs/PERMISSIONS.md`, Phase 6) |

### darb serve (the local web interface)

`darb serve` listens on 127.0.0.1 only, behind a one-time launch token, a
session cookie with a per-tab header secret, Host and Origin checks, JSON-only
POSTs and a strict Content-Security-Policy. Its live scans take only names
the server listed from the AWS config file and the kubeconfig, resolve
credentials in the server, run `darb scan`'s read-only pipeline one at a
time, and withhold any event text that holds a secret. Its threats and
controls are in [SERVE.md](SERVE.md).

Since Phase 10 the page also reaches three things beyond names, each
bounded:

- **Local files:** only below a directory named with `--allow-dir`
  (default: the current directory). Every path is resolved with its links
  followed and refused if it leaves that directory or is not of the kind
  its field needs; files are read only, with `darb scan`'s size limits;
  the browse route returns names and kinds, never content; a binary plan
  is refused, so terraform is never run.
- **AWS keys typed in the page:** held in the server's memory for one
  browser session, as a static credentials provider (no shared AWS file
  is read with them); never in the environment, a file, `~/.aws`, a log,
  an error, an event or a report; never returned (only the key ID's last
  four characters and the account); forgotten on Forget, when the server
  stops, or after 60 minutes unused. Checked with `sts:GetCallerIdentity`
  first; any keys are accepted, a root user's with a warning; only the
  read calls of a live scan are made.
- **Writes:** a snapshot or a patch copy only into a new folder of
  `--out`; a patch applied to the scanned files only after its diff is
  read and confirmed by hash, under `remediate --write`'s conditions.

## 4. Residual risks (accepted)

- AWS keys typed in `darb serve` stay in the process's memory until it is
  reused (Go strings cannot be wiped): anyone who can read the memory of
  the process can read them. darb does not, and will not, detect whether
  those keys can write: that would take calls beyond the read set, so the
  only warning is for a root user's keys (decided, not deferred). Use a
  read-only key, short-lived when possible.

- A user who scans with admin credentials gives the process admin rights; darb
  only issues read calls, but cannot prevent a compromised dependency from using them.
  Mitigated by the supply-chain controls above; recommended: run with
  `SecurityAudit` + `ViewOnlyAccess`.
- Reports are sensitive by nature; darb cannot control where users store them.
  The README states this explicitly.
- False negatives from AWS features darb cannot see: KMS grants that AWS
  services create at runtime (in a Terraform scan) or that could not be
  listed, and S3 object ACLs on buckets with ACLs enabled, can grant access
  darb does not see, so a real path can be missed. Grants are collected and
  evaluated, and Object Ownership is collected (after v0.1.0-rc.1); what
  remains is named in `not-modelled` notes, and an ACL-enabled bucket is a
  coverage gap (DESIGN.md §12.3). *History (Phase 7):* this line once said
  they were reported as coverage gaps when they were not. VPC endpoint
  policies only restrict access, so their absence can only add findings.
