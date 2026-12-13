# Security policy

## Reporting a vulnerability

Please **do not** open a public issue, pull request or discussion. Report
privately through GitHub's *Private vulnerability reporting*:
<https://github.com/r3oof-900/darb/security/advisories/new> (or the
repository's **Security** tab → **Report a vulnerability**). Only the
maintainers see the report and the conversation that follows.

Include the affected version (`darb version`), a description, and a minimal
reproduction (sanitise any real account IDs, ARNs or secrets).

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 3 business days |
| Initial assessment and severity | within 10 business days |
| Fix or mitigation | as fast as severity requires; coordinated disclosure within 90 days |

We credit reporters in the advisory unless you ask us not to.

## Supported versions

Before 1.0, only the latest release receives security fixes.

## Dependency age exceptions

Every requirement must be at least two weeks old (`go run ./tools/depage`,
in CI). The only way past it is an entry in `tools/depage/allow.yaml` for
one module at one version, with the advisory it fixes and an expiry date;
after that date the check ignores the entry and blocks again.

- **`golang.org/x/net v0.64.0`, until 2026-12-22.** It fixes
  [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) (CVE-2026-97044,
  excessive CPU use in IDNA processing, reached through the Kubernetes
  client's HTTP/2 transport), and it is the oldest release that does. It
  was released on 2026-12-08, so it is two weeks old on 2026-12-22, when
  the exception ends; the entry is then removed. Its sums match
  sum.golang.org, and `go mod verify` passes. Its own requirements
  (`golang.org/x/sys v0.50.0`, `golang.org/x/term v0.48.0`,
  `golang.org/x/text v0.44.0`) are older than two weeks and need no
  exception. The rule stays two weeks for everything else, and
  govulncheck is unchanged.

## Scope

In scope: the `darb` binary, its report outputs (e.g. HTML injection), its
handling of inputs and credentials, and the release pipeline. The tool's own
threat model is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

Note: darb reports describe how an environment could be breached. Treat them
as sensitive.

The bidirectional isolates in Arabic reports and in `docs/examples`
(U+2066/U+2068 ... U+2069, which make GitHub warn about "bidirectional Unicode
text") are intended: they keep paths and identifiers left to right inside
right-to-left text. They are not a Trojan Source issue. darb's Go source
writes them only as escapes (`\u2066`), and gosec G116 checks for literal
ones.
