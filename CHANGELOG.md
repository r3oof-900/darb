# Changelog

Changes that a consumer of darb's output must know about: the report
contract (`darb-report/v1`, `schemas/report.v1.schema.json`), the rule
catalog and exit codes. Release notes list every change; this file lists
these.

## Unreleased

### Report contract (`darb-report/v1`)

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

### Live collection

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

### Exit codes

- `scan --aws-snapshot DIR` with no `manifest.json` in `DIR` (an unfinished
  bundle, or not one darb wrote) is a usage error: **exit 2**, with the
  reason. It was exit 3.

### Kubernetes RBAC (item 22)

- The RBAC verbs `bind` and `escalate` are escalations: new edge subs
  `CAN_ESCALATE[rbac-bind]` and `CAN_ESCALATE[rbac-escalate]`, to the
  subject as an admin of the scope. A path through them has the step
  `CAN_ESCALATE <the subject>` (scenario 31). Binding a named ClusterRole
  other than `view` or `cluster-admin`, or binding Roles, is UNKNOWN.
- `DARB-POST-004` now also counts a grant to a group the service account is
  in (`system:serviceaccounts[:<ns>]`, `system:authenticated`); it counted
  only grants naming the account.
### Likely-intended access (item 9)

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

### Classification (item 7)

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

### Remediation fixes (item 28)

- A snapshot's bucket or key policy (`<ARN>#bucket-policy`,
  `<ARN>#key-policy`) is the resource's own policy: a resource-side Deny goes
  in it. It was taken for a managed policy, with a wrong "managed policy used
  by 1 principals" TODO (the KMS message of item 5).
- The Markdown report never prints an empty change (`- narrow: ``): a change
  with no generated edit says what to change by hand, or which side of which
  edge.

### Path listing and cuts (items 32 and 18)

- **Behaviour change:** each pair's paths are listed shortest first, so at
  the cap of 100 the longest are dropped (a direct read was missed before,
  scenario 34). New `paths.max_per_pair` and `paths.max_depth` in darb.yaml.
- New coverage gap kind `paths-truncated` per truncated pair, and new finding
  fields `paths_truncated_detail` (the caps and how to raise them) and
  `cut_incomplete` (a cut that leaves a path: a darb bug, never expected).
- An edge granted by both the identity and the resource policy in one
  account is cut by changing both (one side of two parts, their sum, two
  steps); it was uncuttable.

### Performance (item 25)

- Dominated escalations are no longer built: 10 administrators x 500 roles
  went from 57 s and 796 205 graph edges to 1.4 s and 32 505 edges. No
  finding, score, status, path or cut changes (checked on every golden and
  on 1000 random cases). The `graph` edge counts in reports are lower.

### Service-linked roles (item 33)

- No `modify-policy`, `update-trust` or `boundary` escalation reaches a
  service-linked role (path `/aws-service-role/`): IAM refuses those changes
  (`UnmodifiableEntity`). Paths that went through one are gone.

### Kubernetes manifests split across directories (item 30)

- The manifest directories of one cluster are read together: a tree split
  by kind (`workloads/`, `service-accounts/`, `rbac/`), which `darb scan
  DIR` detects as three inputs, now gives the result of `--k8s` on its
  root. Before, a Deployment whose service account was in another
  directory got a false "service account ... is not in the input" gap,
  its token mount was unknown (a path finding through it was unconfirmed)
  and its `DARB-POST-004` was missing. Each directory is still listed in
  `inputs` with its own digest. Directories of different clusters
  (`--k8s DIR=CLUSTER`) are still read apart.

### Owned Kubernetes objects (item 17)

- A manifest scan attributes a ReplicaSet, Pod or Job to its controller
  owner when that owner is in the input, as a live scan already did: a
  `kubectl get -o yaml` export of a Deployment, its ReplicaSet and its
  Pods gives one entry, the Deployment. Before, each was an entry, so
  `DARB-PATH-*` and `DARB-POST-004` findings were duplicated for the
  ReplicaSet and every Pod. A Pod with no owner, or whose owner is not in
  the input, is still an entry.

### S3 public access (item 12)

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

### Administrator takeover floor (item 26)

- **Scores change.** A path that takes over an administrator scores at
  least 450 (high): an "any permission" principal or the root with no
  boundary, a real role or user with `*` on `*` and no Deny or boundary
  (AdministratorAccess), a cluster-admin subject or one that escalated to
  that cluster-wide, or the legacy token of a cluster-admin service
  account. Before, the 400 weight of an entry inside the cluster kept such
  paths at low or medium (cluster takeover 233-235). The factors are
  unchanged; the finding's evidence names the administrator. More scans
  now exit 1 under the default `--fail-on high` (SCORING.md 1.5).

### Rule catalog

- 2.2.0: `DARB-POST-009` (the root user has an active access key,
  critical).
- 2.3.0: `DARB-POST-010` (the account's S3 Block Public Access is off,
  medium or high); `DARB-POST-008` 1.2.0 (the anonymous caller counts as a
  reacher only through its edge to the resource).
