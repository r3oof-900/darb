# darb — Risk scoring and remediation cut costs

This is the complete, transparent formula. Every finding prints each factor below
next to its score. **This is not CVSS** and is never labelled as such; darb does
not compute CVSS 4.0 vectors.

All arithmetic is **integer fixed point in per-mille** (0–1000), with floor
division after each multiplication, so scores are bit-identical on every platform
(see DESIGN.md §3.4). `a ⊗ b` below means `a * b / 1000` (integer, floor).

## 1. Path findings

```
score      = likelihood ⊗ impact                      (0–1000)
likelihood = exposure ⊗ hops ⊗ preconditions
impact     = min(1000, classification ⊗ blast_radius)
```

### 1.1 Likelihood factors

| Factor | Value (per-mille) | Source |
|---|---|---|
| **exposure** — entry point | `1000` public `LoadBalancer` / `Ingress`; `800` `NodePort`; `500` internal load balancer; `400` any workload under the "assume any pod compromised" threat model; `700` an IAM user or the root with an active access key, or whose keys are not in the input (`credential-leak`, item 4: below a public endpoint, above an internal service; worked in `expected_source.py`, scenario 29: one edge 700 x 1000 x pii 900 = 630, two edges 700 x 900 = 630 x 900 = 567) | entry-point classification (DESIGN.md §5) |
| **hops** | `1000` for 1 edge, then × `900` per extra edge: 1→1000, 2→900, 3→810, 4→729, 5→656, … | number of edges on the path |
| **preconditions** | product over the path's preconditions: `900` each (extra attacker effort, e.g. reaching IMDS), whether known satisfied or UNKNOWN: an UNKNOWN precondition is resolved as satisfied (the worst case) | edge preconditions (e.g. `NODE_ROLE`) |

**Which factors may lower a score (Phase 6 review).** Any factor that input
content can lower must take its worst case; fixed per-rule factors may weight
the score. Input can be written to make darb unsure (an unknown policy, an
unresolved value, a key outside the input), so doubt that comes from the input
never lowers a score. A rule's own confidence (for example `DARB-POST-007`,
`confidence: medium`, DESIGN.md §8.1: "policies may live outside the input")
is fixed in the rule's metadata, no input content changes it, and it weights
the posture score (§2); decided at the Phase 6 review.

**Worst case (Phase 6 review).** The score is that of the resolution of every
UNKNOWN that gives the attacker the most access: an UNKNOWN edge counts as
allowed, an UNKNOWN precondition as satisfied. Doubt lowers the **confidence**
and sets the **status** (DESIGN.md §6.2), never the score: otherwise anyone
could hide a critical path in CI by attaching a managed policy darb does not
know. `confidence` is still reported per finding, and as the factor
`confidence` (the weight of the confidence level: `high` 1000, `medium` 700,
`low` 400) for reading, but it is **not** multiplied into the score.

### 1.2 Impact factors

| Factor | Value (per-mille) | Source |
|---|---|---|
| **classification** — crown jewel | `secret`, `pci`, `phi` 1000; `pii` 900; `confidential` 700; default heuristic "tagged sensitive" 600; `internal` 400; `unclassified` 400; `public` 100 | crown-jewel marking (configurable map); a tag or explicit value is mapped to one of these classes first (below) |
| **blast_radius** | `1000 + 100 × floor(log2(N))`, capped at `1500`, where `N` = number of distinct **classified** crown jewels reachable from the same entry point (`unclassified` ones are not counted; `N = 0` gives 1000) | path engine reachability |

**`unclassified` (decided after v0.1.0-rc.1).** A data store that nothing
classifies (DESIGN.md §5) is a jewel of classification `unclassified`, valued
like `internal`, 400: below every class that names sensitive data, since
nothing says it holds any, and above nothing, since nothing says it does not.
A workload reading one is at most medium (exposure 1000, one edge: 1000 × 400
= 400), so the default `--fail-on high` does not fail on it alone; the
coverage note names every such store, so the fix is to classify it. It is
not counted in blast radius, and posture rules do not apply to it. Scenario
24: an untagged bucket read through IRSA by a workload that is not exposed:
400 × 810 = 324; 324 × 400 = 129, low. `crown_jewels.unclassified: ignore`
drops these jewels and the report says so.

**Values mapped to classes (item 7, after the real-account test).** A
classification tag's value, and an explicit classification, is mapped to a
known class by normalised containment: the value is split into lowercase
tokens at every character that is not a letter or digit and at camelCase
boundaries (`RestrictedPII`: `restricted`, `pii`).

**Classification by containment only raises a classification, never lowers
it** (review of #16). So the classes split in two:

| Class | Matches |
|---|---|
| `secret` | containment: secret, secrets, credential, credentials |
| `pci` | containment: pci, cardholder |
| `phi` | containment: phi, hipaa |
| `pii` | containment: pii, personal, gdpr |
| `confidential` | containment: confidential, restricted |
| `internal` (400, no heavier than `unclassified`) | the whole value only: `internal`, `internal only`, `internal use` |
| `public` (100, below `unclassified`) | the whole value only: `public`, `public data` |

For the heavier classes the heaviest one whose word the value holds wins. A
word of six letters or more also matches inside a token
(`HighlyConfidential`); a shorter one (pii, pci, phi, gdpr) only as a whole
token, so `spiiral` is not pii. A negation before one of them does not lower
it: `Non-PII`, `NotConfidential` and `Unrestricted` keep the class (of
`unclassified` and the class, the heavier is kept; a store tagged about PII
in any way is treated as holding it). `internal` and `public` never match by
containment or a token, so no compound or negation lowers a store:
`NonPublic`, `Not-Public` and `Public-Assets` are no class, and a value that
is no class behaves as before (unclassified, unless listed). Only a whole
value from the list is `public` or `internal`. `crown_jewels.tag_values` stays the list of
values that classify: a value classifies when it, or the class it maps to, is
listed (a listed value is mapped the same way); a listed value that maps to
no class is a class of its own at the "tagged sensitive" weight, 600, as
before. A note lists every value taken as another class. Why: the real
account's `Restricted-PII` bucket was its own class (600) and scored 583,
below the `Confidential` one at 680. Scenario 32, reports (700) reading both
(blast 1100): `Restricted-PII` 700 × 990 = 693, high; `Confidential` 700 ×
770 = 539, high. Its review variants (one bucket, `tag_values: [pii,
public]`): `NonPublic`, `Not-Public`, `Public-Assets` unclassified, 280;
`Public` public, 70; `Non-PII` pii, 630.

### 1.3 Severity bands

| Severity | Score |
|---|---|
| critical | ≥ 700 |
| high | 450–699 |
| medium | 250–449 |
| low | 100–249 |
| info | < 100 |

A path whose decision anywhere is `UNKNOWN` keeps its worst-case score and is
marked `confirmed_unless_denied` (confidence `medium`) or `unconfirmed`
(confidence `low`), DESIGN.md §6.2, and lists what would decide it;
`--fail-on` counts it at that score (an unknown is not a pass).

### 1.4 Worked example (fixture 01, classic)

Public `LoadBalancer` → Deployment `RUNS_AS` SA → `ASSUMES` role →
`CAN_READ_PLAINTEXT` PII bucket (3 edges), all `high`, no preconditions, one jewel.

```
likelihood = 1000 ⊗ 810 ⊗ 1000 ⊗ 1000 = 810
impact     = min(1000, 900 ⊗ 1000)   = 900
score      = 810 ⊗ 900               = 729  → critical
```

Same path when the workload is *not* exposed and only the "assume compromised"
model applies: likelihood `400 ⊗ 810 = 324`, score `324 ⊗ 900 = 291` → medium.

### 1.5 Administrator takeover floor (item 26)

**Rule.** A path finding whose path **takes over an administrator** scores
`max(formula, 450)`: at least high. The formula's factors are unchanged
(exposure, hops, classification, impact); only the score and severity are
raised, and the evidence says so: `severity floor: this path takes over
<administrator>`, plus `; the explicit classification <class> was kept`
when the jewel is classified in `crown_jewels.explicit`. The floor never
lowers a score (`TestPropertyAdminFloorNeverLowers`), applies whatever the
status (`confirmed_unless_denied` or `unconfirmed` too: the severity is the
worst case, the status says how sure), and never applies to posture rules.
Critical stays the formula's alone (a public entry, for example).

**Why.** Under the default threat model every workload may be compromised,
and an entry inside the cluster weighs 400 (§1.1). With classification and
blast radius capped at 1000, such a path scores at most 400, medium, however
much it controls, and each extra edge lowers it more. So a pod that can make
itself cluster-admin, or take over an AWS administrator, scored low (233 to
235 in scenarios 30 and 31), below a pod reading one PII bucket directly
(291). Taking over an administrator is the worst outcome a path can reach:
it gives every jewel in its scope, now and later, so it is high whatever the
entry. The hop rule does not change (each step is still effort; the floor
is about what the path reaches).

**Administrator.** A path takes over one when an edge leads to it, or when
it reaches a node from which `CAN_ESCALATE[sa-token]` leads to one (reading
the legacy token of a cluster-admin service account is acting as it). An
administrator is:

- an "any permission" principal (DESIGN.md 7.2) or the account root, with
  no permissions boundary;
- a real IAM role or user whose identity policies allow `"*"` on `"*"`
  (no condition), with no Deny statement and no permissions boundary
  (AdministratorAccess alone; scenario 29 `admin_user`);
- a Kubernetes subject bound cluster-wide to every verb on every resource
  of every group (cluster-admin), or one that escalated to that cluster-wide
  (`CAN_ESCALATE[rbac-bind]` or `[rbac-escalate]` with the cluster as
  scope).

An admin of **one namespace** is not one: its path is floored only if it
goes on to a real administrator (scenario 31 `namespace_bind` stays 235;
`namespace_to_admin`, through kube-system's cluster-admin, is 450). SCPs
are not considered: an administrator they limit is still floored (the
worst case).

| Scenario | Finding | Formula | Score |
|---|---|---|---|
| 22 vulnerable | app → ops (any permission) → PII | 235 low | 450 high |
| 29 admin_user | ci → break-glass (AdministratorAccess) → Confidential | 441 medium | 450 high |
| 30 (vulnerable, annotation_only, group_grant, secret_through_token) | runner → scanner's token | 360 medium | 450 high |
| 30 explicit_internal | runner → scanner's token (explicitly internal) | 158 low | 450 high |
| 30 (the five with cluster-admin) | runner → token → scanner → api → PII | 233 low | 450 high |
| 30 secret_through_token | runner → token → scanner → db | 291 medium | 450 high |
| 31 (vulnerable, bind_named, escalate, group_grant) | runner → runner (cluster-admin) → api → PII | 235 low | 450 high |
| 31 namespace_to_admin | runner → runner (kube-system) → scanner → api → PII | 212 low | 450 high |
| 34 k8s_escalate | runner → runner (cluster-admin) → token | 324 medium | 450 high |

Unchanged: every path that takes over no administrator (07, 08, 29
vulnerable, 31 namespace_bind, 30 fixed, where scanner only views), and
every one already at or above 450.

## 2. Posture findings

Single-resource rules (IMDSv1, privileged pod, automount, missing public access
block, KMS rotation off, wildcard OIDC `sub`, no default-deny NetworkPolicy) carry
a **base severity** declared in the rule's metadata with a rationale. The score is
`base ⊗ confidence`, with base `critical 850, high 600, medium 350, low 150`.

### 2.1 Weighted takeover rules (catalog 2.5.0)

Five posture rules are about a target an entry point reaches: an AWS
administrator (`DARB-POST-013`), a cluster-admin service account
(`DARB-POST-012`), an IAM identity that is a cluster administrator
(`DARB-POST-015`), an identity that deletes a crown jewel (`DARB-POST-014`,
decided deletes only) and an identity holding a sensitive action on every
resource (`DARB-POST-008`, identity grants an entry reaches). Their score is
the path formula of §1 over the fewest-edge walk (`paths.Shortest`, the
multi-mode BFS of reachability) from each entry to the target, and the best
is kept:

```
score = max(base, exposure ⊗ hops ⊗ preconditions ⊗ impact)
impact: administrator 1000; grant on every resource 700; deletion: the jewel's classification (§1.2)
```

with a blast radius of 1 and the administrator floor of §1.5. The base (high
600) is a floor: the weights raise a takeover that is easy to reach (an
internet-facing workload, a leaked key, one hop) to critical; they never lower
the fixed severity, so the exit code at `--fail-on high` is the same as
before. The evidence gives the line, for example `weighted: likelihood 900
(exposure 1000, 2 edges) ⊗ impact 700 = 630 from <entry>; floor 600`.
Fixture 06: `api` (1000) reaches `analytics-admin` in 3 hops: 810, critical.

The other posture rules keep a fixed base: a setting of one resource (a
privileged container, a key without rotation, a token Secret) is a weakness
whether or not an entry reaches it today.

## 3. Configuration

```yaml
scoring:
  classification_weights: { pii: 900, pci: 1000 }   # overrides; per-mille
  exposure_weights: { node_port: 800 }
```

Overrides are recorded in the report next to each score.

## 4. Remediation cut costs (min-cut capacities)

The chokepoint search (DESIGN.md §7.4) is a **weighted** minimum cut. An edge's
capacity is the cost of the **cheapest change that breaks it**, not a fixed
price for its kind (decided in the third Phase 4 review): the cheapest
*disruption* wins, not the shortest path. Without weights the min-cut would
happily cut `RUNS_AS` or `ASSUMES` — i.e. break the application's own identity.

### 4.1 Sides of an edge, and narrowing versus revoking

An edge the evaluator decides has up to two sides, and each side is a separate
fix. A side counts only if deciding the request again **without** that side's
policies no longer grants (ALLOW or UNKNOWN both count as granting); a side
whose removal changes nothing is not a fix. Edges that come from facts (a pod's
service account, a mapping, an RBAC binding) have exactly one side.

A policy side's fix is one of two kinds (decided in the fourth Phase 4 review):

- **narrow**: every statement that grants the edge on that side is *broad*;
  the fix makes it specific (an exact ARN, an exact principal, an
  encryption-context condition). It costs the side's price.
- **revoke**: at least one statement that grants it is *explicit*: it names
  the target and the principal on purpose, so breaking the edge means deleting
  that grant, which may break a function. It costs the side's price **+ 2**.

**KMS grants (after v0.1.0-rc.1).** A grant is part of the key's resource
side (DESIGN.md §6, KMS grants). It cannot be edited, only revoked or retired
(the KMS API has no UpdateGrant), so a side with a grant is a **revoke**
whatever the grant names: resource, 4. The fix names the grant: delete the
`aws_kms_grant`, or `aws kms revoke-grant`; the generator writes that step and
no patch. Scenario 25: the read (identity, revoke, 3) is cheaper and is cut;
the grant is the alternative.

| Edge | Side | narrow | revoke |
|---|---|---|---|
| `CAN_READ`, `CAN_DECRYPT`, `ASSUMES` (role -> role) | **identity** | **1** | **3** |
| `CAN_READ` (bucket policy), `CAN_DECRYPT` (key policy) | **resource** | **2** | **4** |
| `ASSUMES` (role -> role, IRSA, projected token, Pod Identity, PassRole's service) | **trust** | **5** | **7** |
| `CAN_ESCALATE` (IAM: PassRole, UpdateAssumeRolePolicy, Put/Attach policy, CreatePolicyVersion) | identity | **2** | **4** |

Fact sides have a fixed kind and cost (their price already is that of removing
or turning off something specific):

| Edge | Side | Kind | Cost |
|---|---|---|---|
| `NODE_ROLE`, pod without hostNetwork (require IMDSv2, hop limit 1) | node | narrow | **3** |
| `NODE_ROLE`, hostNetwork pod (turn the node group's metadata endpoint off) | node | revoke | **5** |
| `NODE_ROLE`, hostNetwork pod on a node that already keeps pods out (remove hostNetwork) | workload | revoke | **5** |
| `RUNS_AS[k8s-token]`: the pod's own Kubernetes token, when an RBAC binding of its service account is used on the path (`automountServiceAccountToken: false` takes away rights granted on purpose). With no binding used, the token is on no path: turning it off is hardening (`DARB-POST-004`), not a cut | workload | revoke | **5** |
| `CAN_ESCALATE` via K8s RBAC (remove/limit the binding) | rbac | revoke | **5** |
| `CAN_READ_PLAINTEXT[k8s]` (RBAC `get`/`list`/`watch` on a Kubernetes Secret; remove/limit the rule) | rbac | revoke | **5** |
| `CAN_READ_PLAINTEXT[mount]` (the pod spec names the Secret; stop naming it: the pod loses what it was written to use; Phase 7) | workload | revoke | **5** |
| `CAN_READ_PLAINTEXT[pod-create]` (RBAC `create pods` in the Secret's namespace; remove/limit the rule; Phase 7) | rbac | revoke | **5** |
| `MAPS_TO` (`aws-auth` / access entry) | mapping | revoke | **8** |
| `RUNS_AS` (change the workload's identity) | workload | revoke | **100** |
| `PROTECTS` | none | structural fact, not a permission | **∞** |
| `EXPOSED_TO` (internet -> a publicly exposed workload; remove the exposure: the Service becomes ClusterIP) | exposure | revoke | **20** |
| `HOLDS_KEY` (an IAM user's access keys -> the user; deactivate every active key, a manual step whose CLI darb shows and never runs; item 21) | credential | revoke | **9** |
| `HOLDS_KEY`, the root's access keys (the root should have none) | credential | revoke | **1** |
| any side of a **likely-intended read** (a bucket policy names the principal by its exact ARN; the read and decrypt under the derived read; item 9) | as the side | as the side | its cost **+ 90** (above every other side, below `RUNS_AS`; a side resting only on a resolve step does not count) |
| `CAN_READ_PLAINTEXT` (derived) | none | the cut names the cheaper of its `CAN_READ` / `CAN_DECRYPT` | min of the two |

The edge's capacity is its cheapest side. An edge with no side left is
**uncuttable**: no single change breaks it.

**Two parts together (item 32).** In one account an S3 read (or a secret
read) is allowed when the identity policy or the resource policy allows it,
so when both do, neither change alone breaks the edge. That is not
uncuttable: it is one side of two parts that must change together, the
identity statement and the resource policy, priced at their sum (and reported
as two steps). It was taken for no side at all, so such an edge was
uncuttable and a finding could show no fix where one existed.

**Access keys (item 21).** A credential-leak entry is the principal's
access keys, a node of its own: `HOLDS_KEY` leads from it to the user or
the root. Like `EXPOSED_TO` it is the entry's exposure (700), not a hop, so
it changes no score; the finding still names, locates and fingerprints the
principal, so suppressions and baselines hold. A user's keys cost 9: above
every policy fix (2-7) and above `MAPS_TO` (8), since the closest-to-entry
rule would otherwise let a key cut of 8 beat a mapping fix of 8. The root's
cost 1: the root should have no access key, and nothing after the root is
cuttable (§4.2), so without it the finding had no fix. **A key cut loses
every tie** with a cut of the same known cost, though it is the closest to
the entry: deactivating a key stops whatever uses it, a policy fix only
what the path needs (`cutnet.tieLoss`, half a unit; scenario 29
`tie_nine`). Every active key is one step at one cost (the leaked key may
be any of them), each named by its last four characters; when the keys are
not in the input the step starts with `aws iam list-access-keys`, and the
finding stays unconfirmed.

**AWS managed policies (Phase 6 review).** A grant from a policy AWS owns
(`arn:aws:iam::aws:policy/...`) cannot be narrowed in place: the document
cannot be edited. Its only fix is to **detach** it from the principal
(suggesting a narrower customer managed policy instead): identity side,
`revoke`. One detach breaks every edge that policy grants at once, so it is
**one change**, priced once in a cut, at the dearest identity revoke price
among the edges it breaks (3; 4 when one is a `CAN_ESCALATE`; approved at the
Phase 6 review). A detach applies only to a managed policy whose document is
known (in the vendored snapshot, e.g. AdministratorAccess in scenario 6); an
unknown one is resolved, not detached (below). A fix step
names it by `policy` (the managed policy's ARN); `cut_cost` counts each
change once. When several policies grant an edge's identity side, each must
change, and the fix lists every change (an inline `kms:Decrypt` beside a
managed policy in the snapshot that also grants it: narrow the inline grant,
1, and detach the managed policy, 4: cut 5).
The patch generator (§5) removes the attachment and adds the replacement
policy as an unverified `TODO` when the permissions needed are not known; it
never edits an AWS managed document.

**Resolve: a side that rests only on an unknown (Phase 6 review).** The worst
case is right for severity and wrong as advice: it would tell the user to
delete a grant they may need because *we* lack a document. So when a side of
an edge grants only through an UNKNOWN Allow (a managed policy not in the
snapshot, a key or role not in the input, a condition on an unresolved key or
value), that side's fix is `fix_kind: resolve`, **cost 0**, with no patch:
it names the command that decides it (`tools/refresh-managed-policies`;
`assume: {...}` in `darb.yaml`; `-var-file` or `--plan`; scanning the
missing key or role). Where a side mixes known and unknown grants, the known
ones get their usual fix and the unknown one a resolve step (scenario 19's
`unknown_managed_policy` variant: narrow the inline `kms:Decrypt`, 1, and
resolve the managed policy that is not in the snapshot, 0: cut 1). The §4.2 guards (a principal that may rewrite the
target's policy) never remove a resolve step: a guard is about changes the
principal could undo, and a resolve step is not a change but knowledge;
resolving the key policy also decides whether the role may rewrite it
(decided at the Phase 6 review). A cut with a resolve step has
`remediation_status: partial_pending_resolution` (otherwise `complete`);
`--write` applies only its known steps; the verifier checks those and states
that the paths depending on the unknown must be rescanned after resolution.
The console prints: *resolve the unknowns listed, then rescan: the fix may
need more steps once they are known*. Scenario 10 keeps its Phase 5
behaviour (no patch before `aws:PrincipalOrgID` is known): its cut is now the
resolve step itself.

**IMDS and `NODE_ROLE` (Phase 5).** Sources, and what is our reasoning:

- A pod with `hostNetwork: true` uses the node's network namespace
  (Kubernetes API › PodSpec › `hostNetwork`: "Use the host's network
  namespace").
- The PUT response hop limit counts network hops (EC2 User Guide › "Change
  the PUT response hop limit"); EKS recommends IMDSv2 with a hop limit of 1 to
  keep pods off IMDS (EKS Best Practices › "Restrict access to the instance
  profile assigned to the worker node"). That guide does not discuss
  hostNetwork. **Our reasoning:** a hostNetwork pod makes no extra hop, so the
  hop limit does not stop it; the engine models it so (`imdsReachable`).
- IMDSv2 alone does not stop a compromised pod: the session token is obtained
  with a PUT that the pod can make itself; it protects against requests an
  attacker can only relay (SSRF). Under the assume-compromised model a pod is
  the attacker, so IMDSv2 without the hop limit leaves the edge.
- Turning the endpoint off (EC2 User Guide › "Turn off access to instance
  metadata", `http_endpoint = "disabled"`) stops every pod, hostNetwork or
  not, and everything else on the node that uses IMDS: a revoke.

So the fixes of a hostNetwork pod's `NODE_ROLE` are the endpoint off, and,
only when the node already keeps other pods out, removing hostNetwork; the
cheaper fix is usually elsewhere (narrowing the node role, `CAN_READ`
identity, 1). The verifier rejects a hop limit of 1 for scenario 9 and
accepts it for the same pod without hostNetwork (`TestScenario9HopLimit`).

**`EXPOSED_TO` (Phase 5).** The internet reaches each workload behind a
public (or possibly public: NodePort) exposure. Under assume-compromised (the
default) every pod is an entry already, so the edge is never on a path. Without
it, the internet node is the attacker's entry and the cut may take the
exposure, e.g. when intended access makes every IAM edge uncuttable. Its fix
removes the exposure (revoke, 20): an internal scheme alone would leave the
workload an entry of its own (an internal load balancer, exposure 500), the
same path starting there.

**When a statement is explicit.** The granting statements of a side are the
Allow statements of that side's policies that apply to the request (TRUE or
UNKNOWN). A statement is **explicit** when every element below names its value
exactly; otherwise it is **broad** ("a wildcard that matches in general").

| Element | Explicit | Broad |
|---|---|---|
| `Action` | a value equal to the requested action (any case), even beside wildcards (`["s3:*", "s3:GetObject"]`) | only wildcard values (`s3:Get*`, `*`), or `NotAction` |
| `Resource`, S3 read (identity side) | the bucket name is literal and any wildcard is in the object key: a **narrow prefix** is `arn:aws:s3:::B/` followed by at least one character (`B/*`, `B/reports/*`, `B/k.csv`) | a wildcard in the bucket name (`B*/*`, `arn:aws:s3:::*`), `*`, another bucket (`BB/*` does not start with `B/`), or `NotResource` |
| `Resource`, `sts:AssumeRole` and IAM escalations (identity side) | the exact role (or policy) ARN | any wildcard (`role/adm*`, `*`), or `NotResource` |
| `Principal` (resource and trust side) | the exact principal: the role's ARN, or the exact service (`lambda.amazonaws.com`, `pods.eks.amazonaws.com`) | `"*"`, `{"AWS": "*"}`, an account ID or its `root`, another principal, or `NotPrincipal` |
| Web identity trust (IRSA, projected token) | a condition on `<issuer>:sub`, not negated, whose every value is exactly `system:serviceaccount:<ns>:<name>` (also under `StringLike` without a wildcard) | a wildcard `:sub` (`...:payments:*`), a negated operator, or no `:sub` (only `:aud`) |
| `CAN_DECRYPT[for J]` (both sides) | in addition: a condition on `kms:EncryptionContext:aws:s3:arn`, not negated, whose every value is J's ARN or a narrow prefix of its objects (`J/*`) | no such condition (the key's Resource does not decide: the target is J's data), a wildcard (`arn:aws:s3:::*`), a value naming another bucket too, or a negated operator |

On a resource policy the `Resource` element always means the resource the
policy is attached to (a key policy's `"*"` is "this key"), so only `Principal`,
`Action` and, for a decrypt, the context decide. A value holding an unresolved
Terraform placeholder cannot be shown to be broad and counts as explicit. A
side is **revoke** when any of its granting statements is explicit (breaking
the edge must delete it), **narrow** when all are broad, and **revoke** when no
granting statement can be found (it cannot be shown to be broad). Each boundary
above is a test case (`internal/access/fixkind_test.go`).

Examples: scenario 1's `kms:Decrypt` on `"*"` with no context is broad (narrow,
1) while its `s3:GetObject` on the PII bucket's objects is explicit (revoke, 3),
so the decrypt is cut. Scenario 10's key policy grants `Principal: "*"` with
`aws:PrincipalOrgID` (narrow, key policy, 2); the role's explicit read (revoke,
3) is the alternative.

### 4.2 A principal that can grant itself the access again

A cut only counts if the principal cannot undo it. After a principal that can
give itself the access back, identity-side cuts do not count, and a resource
side it can rewrite does not count either; the cut moves before it:

- a **"role with any permission"** — a principal that can rewrite its own
  policies (DESIGN.md §7.4) — has no identity side on any of its edges;
- a principal that can **rewrite the target's resource policy** in its own
  account — `s3:PutBucketPolicy` on the bucket, `secretsmanager:PutResourcePolicy`
  on a secret, `ssm:PutResourcePolicy` on a parameter (item 41; the
  parameter's resource policies are read with `ssm:GetResourcePolicies`),
  `kms:PutKeyPolicy` or `kms:CreateGrant` on the key — has that rewrite as an
  edge of the graph,
  **whether or not it already has the access** (item 40):
  `CAN_ESCALATE[rewrite-resource-policy]` to the principal "with those
  resource policies granting it", whose edges are cut where each Put* is
  granted (the step names the Put*: `<policy> (s3:PutBucketPolicy)`). Its
  direct read and decrypt keep their own sides: a cut of them counts only
  together with a cut of the rewrite, which the min-cut finds, and the check
  after the cut sees (`TestRewriteSurvivesTheDirectCut`). Every such side
  says so (item 41): its step's `requires` names the Put* to remove, from
  whom, on what, and whether the rewrite is unknown; only a side that
  takes the rewrite away itself (a detach or a resolve of every policy
  granting it) omits it, and a resolve step never has one
  (`TestConditionalSidesSayRequires`). Before item 40 the
  rewrite was not built when the access was already there, and a guard
  refused every direct fix the rewrite survives: no policy cut existed (a
  leaked key's user then had only its key, and no alternative: the live case
  of item 37, scenario 39), and an UNKNOWN rewrite, which never guarded, let a
  cut of the direct read alone pass (29 `rewrite_unknown_direct`). Dominance
  hides the rewrite's path when the access is direct (DESIGN.md 8); its edges
  enter the cut. One change of a policy statement breaks every edge it
  grants: the cut prices it once, at its dearest, and the network shares it;
  a change the search makes before and after an escalation (a principal and
  its synthetic twin) is reused rather than paid twice.
- a role's **trust policy** (`iam:UpdateAssumeRolePolicy`) is already its
  own edge, `CAN_ESCALATE[iam:update-trust]`, built beside every `ASSUMES`
  whether or not the assume is granted (same account only), so its cut is
  that edge's; the `ASSUMES` it rewrites keeps the guard below.
- **across accounts** no principal rewrites another account's resource
  policy (only its owner's principals may: `PutBucketPolicy`,
  `PutKeyPolicy`, `PutResourcePolicy` are the owner's calls), so no rewrite
  edge is built there; a resource side such a principal could still rewrite
  (an UNKNOWN rewrite counts: the side cannot be relied on) is not counted,
  and its identity grant, still required across accounts, still counts.

The ability to grant oneself access again is not a fixed property of a role:
it is itself permissions, which the graph holds as `CAN_ESCALATE` edges to the
"role with any permission" node, and those edges are cut like any other (a
role's own `iam:PutRolePolicy` grant: identity side). Only the synthetic node
has no identity side, and nothing after it is cuttable; the min-cut finds when
cutting the escalation together with the direct grant is cheaper than cutting
before the role (scenario 22, dominance variant; decided at the Phase 6
review).

Scenario 6 is the reference: `analytics-admin` can rewrite its own policies, the
warehouse key's policy and the bucket policy, so nothing after it is cuttable;
the cut is `ASSUMES payments-api -> analytics-admin`, identity side, narrow,
cost 1 (`payments-api` has `sts:AssumeRole` on `"*"`: narrow it to the roles it
needs), with the trust side (cost 5) as the other fix.

### 4.3 What a finding reports

- `chokepoints`: the cut edges, in the notation `KIND[sub][for J] from -> to`
  (`RUNS_AS[k8s-token]`, `CAN_ESCALATE[iam:modify-policy]`, `CAN_ESCALATE[rbac]`,
  ...: two escalations between the same nodes stay distinct): every edge of
  the finding the chosen changes break, and only edges on a way from the
  entry to this jewel (item 43); `cut_cost`: the sum of the costs of the
  distinct changes (a detach shared by several edges counts once).
- `fix`: one step per change (item 43): its side, its `fix_kind` (`narrow`
  | `revoke`), what it changes and its cost, counted once however many
  edges it breaks; `edges` lists them when there are several (`edge` is the
  first). The steps' costs sum to `cut_cost`, always
  (`TestConditionalSidesSayRequires`). A statement change is priced at the
  dearest edge kind it breaks in the finding (one statement granting a read
  and the `s3:PutBucketPolicy` of its rewrite: the rewrite's revoke, 4). It
  names the statement (item 44): a revoke, the statement and every action
  it removes (`<policy> Buckets (s3:GetObject, s3:PutObject,
  s3:PutBucketPolicy, s3:ListBucket)`); a narrow, what the statement stops
  granting, on which resources (identity side) or to which principals
  (resource and trust sides), and what stays, as the patch does it: an
  explicit Deny of exactly those actions there, the statement not edited.
  With a wildcard or a NotAction it says "everything else kms:* grants
  stays (except kms:CreateGrant, kms:Decrypt, kms:PutKeyPolicy to those)";
  with a list, the other actions it keeps and the denied ones elsewhere. A
  public grant's narrow turns RestrictPublicBuckets on, and says so
  (`TestNarrowPatchIsTheDenyItsLabelSays`: every narrowed side of every
  fixture's fix, against its generated patch). The side of a rewritten
  principal's edge is cut where the rewrite's Put* is granted, so its patch
  denies (or revokes) the Put*s, not the access: a Deny of the access in
  the resource's policy would not hold against a principal that may
  rewrite that policy. Likewise on the identity side the Deny goes in the
  principal's own policies, which it must not be able to take back: a
  rewrite of them (`PutRolePolicy`, `AttachRolePolicy`,
  `CreatePolicyVersion` on itself, `SetDefaultPolicyVersion` back to a
  version without the Deny) is an escalation edge, so the same fix cuts it;
  and every policy that grants the side holds its own copy of the Deny, so
  deleting or detaching one (which is no escalation: it only removes
  permissions) takes its grant with its copy. A granting policy that cannot
  hold a copy (a managed policy others use) makes the change a step by hand
  (`TestNarrowDenyHoldsAgainstSelfModification`, and every fixture in
  `TestNarrowPatchIsTheDenyItsLabelSays`).
  `other_side_fix`: the other sides that also break each cut edge, dearer.
  The console prints a revoke with a warning: *this removes an explicit
  grant; confirm it is not needed*.
- **How the cut is found (item 42).** The flow network holds the moves from
  the entry that lie on a way to the jewel, each part of each side its own
  arc. One change breaks several edges, but an arc shared by them would join
  their units: a false path from one edge's tail to another's head, which
  can make the min-cut choose a dearer change (it did since item 40, for
  the cut only: no finding, score, status or exit code changed, checked on
  every fixture). So the network pays a change once per edge it breaks;
  a greedy search then takes each change with two arcs or more as paid
  (its arcs free, its price counted once), keeps the cheapest cut at its
  true price, and repeats until nothing is cheaper. Then every change the
  cut holds without is dropped (a breadth-first search over the finding's
  moves), dearest first. The result is **complete** (no path is left,
  `cut_incomplete`) and **minimal** (no change can go: without any one, a
  path is left; checked after every cut). It is **not guaranteed to be the
  minimum** when changes are shared between edges, before and after an
  escalation: the greedy search may miss a cheaper set of changes. The
  property test `TestCutIsMinimalAndPricedOnce` compares it by brute force
  with every set of changes on small random graphs (thousands of cuts, a
  thousand with two changes or more, with escalations and edges towards
  another jewel) and has found no cheaper cut. A side that holds only
  together with removing a rewrite (`requires`, §4.2) has that rewrite cut
  in the same fix; a step whose own change removes the rewrite shows no
  requirement.
- **Every list, one step per change (item 45).** `fix`,
  `alternative_fix_detail` and `other_side_fix` each list a change once, at
  its price in the finding, with the edges it breaks. A change is one part
  of a side: a side of two parts (one account's identity and resource
  policies, item 32) is two changes, so a statement in it and in a side of
  one part (the read after a rewrite) is one step. `alternative_cost` is
  what the alternative costs: its steps sum to it, as `fix` sums to
  `cut_cost`. A cut's list (`fix`, `alternative_fix_detail`) shows no
  requirement another of its steps meets; since every requirement of a
  cut is met in it (above), they show none. `other_side_fix` is not a cut:
  each step is one side alone, and keeps its `requires` as an explanation
  (unless the step itself removes the rewrite). Checked on every fixture,
  for the three lists (`TestConditionalSidesSayRequires`).
- `alternative_fix`: the cheapest **complete** cut that shares no edge with
  the chosen one: it breaks every path of the finding, the dominated paths
  included (DESIGN.md §8); `alternative_fix_detail`: the cheapest fix of each
  of its edges, with side, kind and cost. It is the min-cut computed again
  with the chosen cut's edges uncuttable, so its ties are the min-cut's
  (closest to the entry). With resolve steps (§4.1, Phase 6 review): a tie
  between a known step and a resolve step cannot happen (a known step costs
  at least 1, a resolve step 0); between cuts as cheap in known changes, the
  one with fewer distinct resolving commands wins, then the one with fewer
  steps, then the one closest to the entry: the user runs commands, not
  steps (Phase 6 review; `TestResolveTieFewestCommandsThenSteps`; the engine
  searches the sets of commands, up to 8 distinct ones). When the chosen cut has a resolve step, the alternative is the
  cheapest cut sharing no edge with it **made of known steps only**, so the
  user has a fix to apply now; if there is none, `alternative_fix: []`
  (scenario 13 static: the trust and the read both rest on unresolved
  values). An alternative made only of resolve steps whose commands are a
  subset of the chosen cut's is never offered. A cut that contains `RUNS_AS`, the workload's
  identity edge (100), or any other edge from Kubernetes facts with a fixed
  cost of 100 or more, is never offered: changing a workload's identity is
  not a useful alternative. `RUNS_AS[k8s-token]` (5) is not excluded. When none is
  left, `alternative_fix: []` (scenario 12: the path is one edge). Decided
  at the Phase 6 review (it replaces "the other cuttable underlying edge").
  Where a derived read is cut, this gives the result of the old definition,
  the other underlying edge, whenever that edge is strictly the cheapest such
  cut (scenarios 1, 4, 5, 8 api, 10, 16, 17, 19, 20, 22 PATH-001); it
  differs where something cheaper, or as cheap and closer to the entry,
  exists: scenario 7 (the PassRole grant, narrow, 2).
- `uncuttable`: each underlying edge of a cut derived read that no single
  change breaks, with the reason; it is not hidden, and is independent of the
  alternative (Phase 6 review).
- **Tie rule.** When the two underlying edges cost exactly the same, the cut
  names `CAN_DECRYPT[for jewel]` (an encryption-context condition removes
  exactly this path). It is kept only for that case, e.g. `s3:GetObject` and
  `kms:Decrypt` both on `"*"` (both narrow, 1); no fixture uses it, since
  explicit grants cost more (`internal/paths` tests both the tie and a
  cheaper read).
- `shared_fix_possible: [<resource ARN>]`: one change to that resource's policy
  can break two or more of the cut edges. Shared fixes are priced in Phase 5;
  until then `cut_cost` counts edges and is **not** the size of the fix.

Rules:

- **`intended_access` is the strongest constraint**: every edge of the route
  that realises a declared entry through the workload's own identity
  (DESIGN.md §5) is uncuttable, whatever its cost (tested: scenario 1 with its
  read declared intended has no fix). Any other route of the pair is a
  finding, cut without touching the own route (scenario 28: the other role's
  trust, narrow, 5).
- **Uncuttable** (`∞`): `PROTECTS`; every edge with no side left (§4.2); every
  edge listed in `remediation.uncuttable_edges` in `darb.yaml`; and the
  intended-access edges above.
- Costs can be overridden per edge kind (`remediation.cut_costs`, integers ≥ 1);
  an override replaces the edge's cheapest side cost for every edge of that
  kind, but never makes an edge with no side cuttable. The fingerprint never
  depends on these costs (DESIGN.md §8).
- If no finite cut exists, the finding reports **"no fix within constraints"**.
- Ties: the cut is the one closest to the entry (the edges leaving the set the
  entry still reaches in the residual network after the maximum flow), which is
  deterministic because the graph and its arc order are. Not implemented yet: a
  per-edge `cost_source` field, and naming the constraints that block a
  missing fix.

```yaml
remediation:
  cut_costs: { ASSUMES: 7 }
  uncuttable_edges:
    - kind: ASSUMES
      from: "k8s:prod/payments/ServiceAccount/api"
      to:   "arn:aws:iam::111122223333:role/payments-api"
      reason: "payments API identity"
```
