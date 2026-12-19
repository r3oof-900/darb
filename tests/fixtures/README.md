# Golden scenarios

The scenarios of docs/DESIGN.md section 13, each with a `vulnerable` and a
`fixed` variant. Fixtures are **immutable**: tests copy each variant to a
temporary directory before reading it (`internal/app/golden_test.go`), and CI
fails if `git diff --exit-code -- tests/fixtures` is not clean after the tests.

## Layout of a variant

| Path | Meaning |
|---|---|
| `darb.yaml` | configuration (account, region, cluster `prod` and its IRSA issuer, intended access) |
| `terraform/` | Terraform scanned statically (HCL) |
| `plan.json` | Terraform plan JSON; when present, the variant is scanned from the plan, and `terraform/` separately in static mode |
| `k8s/` | Kubernetes manifests of cluster `prod`; `k8s/<region>/` are the clusters darb.yaml declares in those regions (scenario 18); other subdirectories are read as `darb scan` detects them (scenario 35) |
| `snapshot/` | an offline AWS snapshot (`darb-snapshot/v1`) |
| `normalized.golden.json` | the normalized inventory, coverage gaps and entry points (Phase 3) |
| `normalized.static.golden.json` | the same for the static scan, when a plan is present |
| `expected.json` | findings by rule ID and fingerprint (added in Phase 4, with the rules) |

Regenerate goldens with `task golden` and review every changed line: a golden
diff is a behaviour change.

## Scenarios

| # | Directory | Tests | Vulnerable | Fixed |
|---|---|---|---|---|
| 1 | `01_classic` | IRSA → role → `kms:Decrypt` on `*` + `s3:GetObject` → CMK → PII bucket | path | reads only the receipts bucket, decrypt scoped by encryption context |
| 2a | `02a_ec_bucket_key` | Bucket Key on; decrypt on key A with `StringEquals` context = bucket A; A is `intended_access` | no path to B; intended access verified | plus a Deny bucket policy on B |
| 2b | `02b_ec_object_arn` | no Bucket Key; decrypt on key A with `StringLike` context = `A/*` | no path to B; intended access verified | plus a Deny bucket policy on B |
| 2c | `02c_ec_mismatch` | no Bucket Key; `StringEquals` context = bucket A (never sent) | no path to B; intended access **not satisfied** | the `StringLike` form |
| 3 | `03_ec_other_bucket` | `s3:GetObject` on PII bucket B, decrypt on B's key only with another bucket's encryption context | no path to B | no read on B at all |
| 4 | `04_wildcard_sub` | trust `StringLike :sub = system:serviceaccount:*:*` | any SA → role → PII | `:sub` pinned |
| 5 | `05_aud_only` | trust with `:aud` only | any SA → role → PII | `:sub` pinned |
| 4b | `04b_create_pods_wildcard` | unannotated SA `tools/builder` with RBAC `create pods` in `tools`; wildcard trust | path via CAN_ESCALATE (own token, minted STS token) | `:sub` pinned |
| 6 | `06_role_chain_cross_account` | `sts:AssumeRole` on `*` → `AdministratorAccess` role in account 444455556666 trusting 111122223333 root | cross-account path | AssumeRole scoped to one role |
| 7 | `07_passrole_lambda` | `iam:PassRole` on `*` + `lambda:CreateFunction` + `lambda:InvokeFunction` → role reading PII | escalation path | PassRole scoped and conditioned, no InvokeFunction |
| 8 | `08_rbac_create_pods` | SA `ci` may `create pods` in `payments`, where SA `api` has an IRSA role reading PII | escalation path | `get/list/watch` only |
| 9 | `09_hostnetwork_imds` | `hostNetwork` DaemonSet, IMDSv1 (`http_tokens = optional`, hop limit 2) → node role → `s3:GetObject` on `*` → SSE-S3 PII bucket | path with precondition | IMDSv2 required, hop limit 1, no hostNetwork |
| 10 | `10_kms_principal_org_id` | key policy grants `kms:Decrypt` to `{"AWS": "*"}` with `aws:PrincipalOrgID` | UNKNOWN unless the org ID is configured | key policy names the role |
| 11 | `11_boundary_deny` | scenario 1 + a permissions boundary with an explicit Deny on the PII objects | no path (boundary deny) | boundary that allows only queues and logs |
| 12 | `12_public_bucket` | bucket policy `Principal "*"`, Block Public Access off, SSE-S3 | public read | Block Public Access on, policy names one role |
| 12 (account_block) | `12_public_bucket/account_block` | the vulnerable files plus `aws_s3_account_public_access_block`, `restrict_public_buckets = true` (Phase 7) | no path, no `DARB-POST-005`; `DARB-POST-008` stays | — |
| 13 | `13_module_for_each` | module + `for_each` → 3 IRSA roles reading PII (`toset(...)` + `aws_iam_role.r[each.value]`; bucket SSE-S3 stated explicitly). `plan.json` is real `terraform show -json` output (see below), scanned with `terraform/` as its configuration | plan: 3 roles resolved; static: unresolved, reported | roles read a non-PII bucket |
| 14 | `14_same_names_two_accounts` | role `app` and bucket `data-<account>` in two accounts (snapshot); workloads `apps/app-a` and `apps/app-b` assume each account's role by IRSA | two distinct nodes, two findings, nothing crosses between the accounts | account 444455556666's role can only list |
| 15 | `15_empty_input` | nothing to scan | `collected: 0` → exit 3, never "0 findings" | one namespace manifest |
| 16 | `16_malformed_inputs` | malformed YAML and HCL next to a valid copy of scenario 1 | both reported with file:line; the rest is loaded | valid files only |
| 1b | `01b_classic_intended` | scenario 1 + receipts bucket (own key), read declared in `intended_access` | path; verified root-cause fix | `kms:Decrypt` narrowed to the receipts key |
| 17 | `17_pod_identity_classic` | scenario 1 through EKS Pod Identity: association payments/api, trust `pods.eks.amazonaws.com` for `sts:AssumeRole` + `sts:TagSession` pinned by session tags, agent add-on | path (as scenario 1) | as scenario 1 fixed |
| 18 | `18_same_cluster_name_two_regions` | two clusters named `prod` (eu-west-1, us-east-1), `apps/app` in each bound to its own role; manifests in `k8s/<region>/` | two paths, nothing crossing, no gap | the us-east-1 role only lists |
| 19 | `19_secrets_manager` | IRSA → role → `GetSecretValue` + `kms:Decrypt` on `*` → Secrets Manager secret | path | decrypt conditioned on another secret's `SecretARN`; item 41: `rewrite_beside_read` (PutResourcePolicy beside the read: the alternative is the trust, not the read alone) and `rewrite_only` (PutResourcePolicy without GetSecretValue: `DARB-PATH-002` through the rewrite, 729) |
| 20 | `20_ssm_securestring` | IRSA → role → `ssm:GetParameter` + `kms:Decrypt` on `*` → SecureString | path | decrypt conditioned on another parameter's `PARAMETER_ARN`; item 41: `rewrite_only` (ssm:PutResourcePolicy without GetParameter: `DARB-PATH-002`, 729) |
| 21 | `21_k8s_secret` | token mounted + RBAC `get secrets` → Kubernetes Secret | direct path (the pod's own token) | `automountServiceAccountToken: false` |
| 23 | `23_k8s_secret_mount` | Secret named in env and a volume (no RBAC); `create pods` in its namespace | two paths (mount; pod creation) | an untagged Secret named (an `unclassified` path, 160 low); pods read only |
| 22 | `22_direct_and_escalation` | `role/app` reads PII (decrypt on an unresolved variable) and may assume `role/ops`, which rewrites its own policy; `dominance`: `role/app` decrypts and rewrites its own policy | a direct and an escalation finding for one pair; `dominance`: one direct finding whose cut includes the escalation | `role/ops` only lists |
| 24 | `24_unclassified_bucket` | untagged bucket read through IRSA; `ignore`: `crown_jewels.unclassified: ignore` | an `unclassified` path, 129 low, and a note naming the bucket; `ignore`: no path, a note | the role only writes |
| 25 | `25_kms_grant` | key policy names only the key admin; an `aws_kms_grant` gives payments-api `Decrypt` | a path through the grant, 729 critical | the grant constrained to another bucket's encryption context |
| 26 | `26_s3_acl` | Object Ownership `ObjectWriter`, a `public-read` bucket ACL | no path (a bucket ACL only lists objects); one gap for the object ACLs | `BucketOwnerEnforced` |
| 27 | `27_kms_grant_cross_account` | a grant to a role of another account with no kms permission of its own | an unconfirmed path, 729 critical (worst case) | the grantee's identity policy denies `kms:Decrypt` |
| 28 | `28_intended_other_route` | api and etl-job each read the PII bucket as declared through their own roles; `etl-reader`'s trust checks `:aud` only | the other route api → `etl-reader` → PII is reported (729 critical) with a note; cut: pin `:sub` on `etl-reader`'s trust | `:sub` pinned: no path, no note |
| 30 | `30_sa_token_secret` | runner reads a cluster-admin's legacy token Secret (`heuristic:sa-token`) and acts as it | runner → token (360) and → PII through the token, cluster-admin and IRSA (233); variants: by annotation, by group grant, another namespace, explicit classification | the token's account only views: unclassified, no PII path |
| 31 | `31_rbac_bind_escalate` | runner may `bind` cluster-admin to itself (bind on clusterroles, create clusterrolebindings) and so creates pods as payments/api | runner → PII through the escalation and IRSA (235, floored to 450 high: cluster-admin, item 26); variants: in the namespace, through a group, `escalate` on its own role, `bind` on a named role (UNKNOWN); `namespace_bind` stays 235 (an admin of one namespace), `namespace_to_admin` (the bind in kube-system, whose scanner is cluster-admin) is 450 (item 26) | bind limited to `view`; the namespace or the role does not match: no path from runner |
| 32 | `32_tag_value_classes` | the IAM user reports (700) reads a `Restricted-PII` and a `Confidential` bucket | PII 693 > Confidential 539 (both high), with a note on the mapping; default `tag_values`: PII 630, Confidential unclassified 280; containment never lowers: `NonPublic`, `Not-Public`, `Public-Assets` unclassified (280), `Public` public (70), `Non-PII` pii (630) | — |
| 33 | `33_likely_intended` | scenario 1 with a bucket policy naming payments-api by its exact ARN | api → PII 729, the read not cut (likely intended): the IRSA trust is the fix, and the finding names the `intended_access` entry to confirm | declared: not reported, verified; another role named: scenario 1's cut; the trust uncuttable: the likely read's decrypt is cut (91), with the note |
| 34 | `34_shortest_paths` | ci reads PII directly and may CreateAccessKey for three admins who reach 40 reader roles: more than 100 paths | the direct PATH-001 (630, 2 edges) is listed and cut with the escalations; the pair gets a `paths-truncated` note, not a gap (item 36), and the finding, which lists one path, is not marked truncated; K8s: an escalated subject reads a token in 3 edges (324) past longer controller chains | — |
| 35 | `35_k8s_split_tree` | scenario 8's manifests split by kind into `k8s/workloads/`, `k8s/service-accounts/`, `k8s/rbac/`, read as `darb scan <dir>` detects them (three directories, no cluster named) | scenario 8's findings, no "is not in the input" gap (item 30) | scenario 8 fixed |
| 36 | `36_owned_pods` | scenario 8 plus the ReplicaSet of `ci-runner` and one of its Pods, as `kubectl get -o yaml` exports them (`ownerReferences`, controller) | scenario 8's findings: the ReplicaSet and the Pod are the Deployment, no entries of their own (item 17) | scenario 8 fixed |
| 37 | `37_public_access` | one untagged bucket, `crown_jewels.unclassified: ignore`; variants: `vulnerable` (`BlockPublicPolicy` on, `RestrictPublicBuckets` off, a public policy), `restricted` (bucket `RestrictPublicBuckets` on), `account_restricts` (only the account's on), `source_ip` (a fixed `aws:SourceIp`: not public), `public_acl` (`public-read` with ACLs enabled), `acl_ignored` (plus `IgnorePublicAcls`); the account's Block Public Access is all off except in `account_restricts` | `vulnerable`: `DARB-POST-008` high through the anonymous edge, `DARB-POST-010` high; `restricted`: both medium; `account_restricts`: `DARB-POST-008` medium, no `DARB-POST-010`; `source_ip`: no `DARB-POST-008`, `DARB-POST-010` medium; `public_acl`: `DARB-POST-010` high; `acl_ignored`: medium (item 12) | — |
| 38 | `38_prefix_grant` | item 39: a leaked-key user with `s3:GetObject` on `pii/orders/*` only; variants: `prefix_read` (SSE-S3), `partial_deny` (a bucket policy Denies `orders/2024/*`), `whole_deny` (Denies `pii/*`), `kms_nested` (SSE-KMS, no Bucket Key, decrypt under `orders/2025/*`), `kms_mismatch` (decrypt under `invoices/*`), `bucket_key` (decrypt under `orders/*` with a Bucket Key on), `object_tag` (the read conditioned on `s3:ExistingObjectTag`) | `prefix_read`, `partial_deny`: `DARB-PATH-001` 630 confirmed, cut the read (3); `kms_nested`: 630 confirmed, cut the key policy's delegation (2); `whole_deny`, `kms_mismatch`, `bucket_key`: no path; `object_tag`: 630 unconfirmed, a resolve step | — |
| 39 | `39_rewrite_with_direct` | item 40: a leaked-key user reads and decrypts directly and may PutBucketPolicy, PutKeyPolicy (the key policy also names it) and CreateAccessKey to two AdministratorAccess users (the live case of item 37); `read_alone`: GetObject and PutBucketPolicy only | the cut is the revoke of the statement granting the read and PutBucketPolicy (one change, 4) and the CreateAccessKey narrow (one step for both admins, 2): 6 (item 42; it was 8 through the key policy), the key (9) the alternative; `read_alone`: the read and the rewrite, one statement, one step (4), the key the alternative; the direct read alone is no cut | — |
| 40 | `40_iam_cluster_admin` | catalog 2.4.0: role `deployer` holds the EKS access policy `AmazonEKSClusterAdminPolicy` cluster-wide; role `oncall` is mapped to `system:masters` in `aws-auth` | `DARB-POST-015` for both roles (600, high) | `AmazonEKSViewPolicy`, and a group no binding names: nothing |
| 41 | `41_pod_security` | catalog 2.5.0: a node agent with `hostPID`, the containerd socket as `hostPath` and `SYS_ADMIN`; a Job with an AWS key written in its env; a service account reading every Secret; `system:unauthenticated` bound to a pod viewer | `DARB-POST-023`, `-024` (critical), `-025`, `-026`, `-021`, `-027`, `-028` (critical) | Restricted pods, a Secret reference, one named Secret, no anonymous binding: `DARB-POST-007` alone |

For the "no path" scenarios (2, 3, 11) the vulnerable variant is the near-miss
configuration that must *not* produce a path; the fixed variant is a hardened
version that must not either.

## Regenerating the scenario 13 plan

`13_module_for_each/<variant>/plan.json` is real Terraform output, made without
an AWS account:

```powershell
./scripts/generate-fixture-plan.ps1 -Variant vulnerable
./scripts/generate-fixture-plan.ps1 -Variant fixed
```

The plan collector's real test plans are regenerated the same way, e.g.
`./scripts/generate-fixture-plan.ps1 -Source internal/collect/terraform/plan/testdata/for_each_map/terraform -Out internal/collect/terraform/plan/testdata/for_each_map/plan.json`.

The script copies `terraform/` to a temporary directory (the fixture is not
touched), adds a `mock_override.tf` with fake credentials,
`skip_credentials_validation`, `skip_requesting_account_id`,
`skip_metadata_api_check`, `skip_region_validation` and
`allowed_account_ids = null` (the provider cannot check the allowed account
without looking it up; `darb.yaml` sets the account), then runs
`terraform init`, `terraform plan -refresh=false -out=plan.tfplan` and
`terraform show -json plan.tfplan`. Nothing is applied and no AWS API is
called. Committed files were made with Terraform 1.17.1 and `hashicorp/aws`
6.73.0. Review the diff and the goldens (`task golden`) before committing.
