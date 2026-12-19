"""Hand-written expected findings for every fixture variant.

Written from docs/DESIGN.md section 13.2 (scenario table) and 13.1 (read
audit), and, for posture rules, from reading the fixture files - before any
rule existed (Phase 4). Never generated from tool output; a mismatch is
investigated and shown in review, never fixed here to match the tool.

Each score is worked by hand from docs/SCORING.md (per-mille, floor after
each multiplication); the arithmetic is in the comments. Run
`python tests/fixtures/expected_source.py` to write the expected.json files.
"""
import hashlib
import json
import pathlib

ACCT = "111122223333"
ROLE = f"arn:aws:iam::{ACCT}:role/payments-api"
# Phase 6 (cluster identity by ARN, DESIGN.md 5): a Kubernetes identity is
# k8s:{cluster key}/{namespace}/{kind}/{name}, the key being the cluster's
# ARN when its account and region are known. Every scenario with Kubernetes
# input declares prod in 111122223333, us-east-1 in its darb.yaml, so its
# key is this ARN; it is derived from darb.yaml, not read from the tool.
PROD = f"arn:aws:eks:us-east-1:{ACCT}:cluster/prod"
PII = "arn:aws:s3:::acme-customer-pii"
PII_KEY = f"arn:aws:kms:us-east-1:{ACCT}:key/tf-aws_kms_key.pii"
RECEIPTS_KEY = f"arn:aws:kms:us-east-1:{ACCT}:key/tf-aws_kms_key.receipts"
API = f"k8s:{PROD}/payments/Deployment/api"
SA_API = f"k8s:{PROD}/payments/ServiceAccount/api"
NS_PAYMENTS = f"k8s:{PROD}//Namespace/payments"
ROTATION_DEFAULT = "terraform.aws_kms_key.enable_key_rotation"
S3_DEFAULT = "s3.default-encryption"
AUTOMOUNT_DEFAULT = "k8s.automountServiceAccountToken"
# Group A of the Phase 4 review: every IRSA hop in these fixtures relies on
# two documented defaults (DESIGN.md 4.7): no eks.amazonaws.com/audience
# annotation (audience sts.amazonaws.com) and no OIDC provider in the input
# (its documented audience sts.amazonaws.com). A Pod Identity hop relies on
# disable_session_tags not being set.
OIDC_DEFAULT = "eks.irsa.oidc-provider-audience"
IRSA_DEFAULTS = ["eks.irsa.audience", OIDC_DEFAULT]
POD_IDENTITY_DEFAULTS = ["eks.pod-identity.disableSessionTags"]


def path_finding(rule, entry, jewel, path, score, severity, chokepoints, alternative=None,
                 confirmed=True, confidence="high", defaults=None, fix=None, other_side=None,
                 alternative_detail=None, status=None, undecided=None, also_fixes=None, uncuttable=None,
                 shared_fix=None, likely_intended=None):
    # Phase 6 review (DESIGN.md 6.2, SCORING.md 1): the score is the worst
    # case of every unknown; the status says what kind of unknown there is.
    status = status or ("confirmed" if confirmed else "unconfirmed")
    assert confirmed == (status == "confirmed")
    # Phase 5, step 1: every finding with a cut states the side, kind and
    # cost of the chosen fix, of the other sides of the cut edges, and of the
    # alternative's fix (empty lists when there are none), so any change of a
    # cost fails the golden test.
    assert chokepoints == [] or (fix is not None and other_side is not None and alternative_detail is not None), \
        f"{rule} {entry} -> {jewel}: state fix, other_side and alternative_detail"
    return {
        "rule": rule, "entry": entry, "jewel": jewel, "path": path,
        "confirmed": confirmed, "confidence": confidence, "score": score, "severity": severity,
        "chokepoints": chokepoints, "alternative_fix": alternative or [], "defaults_used": defaults or [],
        "fix": fix or [], "other_side_fix": other_side or [], "alternative_fix_detail": alternative_detail or [],
        "status": status, **({"undecided": undecided} if undecided else {}),
        # Phase 6 review: the findings of other rules the cut also fixes, and
        # the underlying edges of a cut derived read that no change breaks.
        "also_fixes": also_fixes or [], "uncuttable": [{"edge": e} for e in (uncuttable or [])],
        # Phase 6 review: the policies one change to which breaks two or more
        # cut edges (stated where derived).
        **({"shared_fix_possible": shared_fix} if shared_fix is not None else {}),
        # Item 9: the likely-intended pairs on the finding's paths (a bucket
        # policy naming the principal exactly), each with the workloads
        # whose declaration in darb.yaml would confirm it; stated where
        # derived, none expected otherwise.
        **({"likely_intended": likely_intended} if likely_intended else {}),
        # Round 7: a cut with a resolve step is pending resolution.
        **({"remediation_status": "partial_pending_resolution"
            if any(x["fix_kind"] == "resolve" for x in fix or []) else "complete"} if chokepoints else {}),
    }


def step(edge, side, kind, cost, policy=None, resolve=None, requires=None, edges=None):
    # One fix of one edge (SCORING.md 4): side, narrow (make a broad grant
    # specific) or revoke (remove an explicit grant, 2 more), and cost.
    # Phase 6 review: a detach of an AWS managed policy names the policy;
    # it is one change however many edges it breaks.
    # Round 7: a side resting only on an unknown Allow is resolved (cost 0,
    # no patch), naming the command that decides it.
    assert (kind == "resolve") == (resolve is not None) and (kind != "resolve" or cost == 0)
    # Item 41: a side of a principal's direct edge that holds only together
    # with a cut of its rewrite of the same resource says so (requires).
    # Item 43 (approved): one step per change, at its price once, naming
    # every edge of the finding it breaks when more than one (edges, sorted;
    # edge is the first); a finding's steps cost what its cut costs.
    if edges:
        edges = sorted(edges)
        assert edge == edges[0]
    return {"edge": edge, "side": side, "fix_kind": kind, "cost": cost, **({"policy": policy} if policy else {}),
            **({"edges": edges} if edges else {}),
            **({"resolve": resolve} if resolve else {}), **({"requires": requires} if requires else {})}


# Item 26 (approved, option c; SCORING.md 1.5): a path that takes over an
# administrator - it passes through one, or reads one's credential (the
# legacy token of a cluster-admin service account) - scores at least 450,
# high: max(formula, 450). An administrator is an unrestricted "any
# permission" node or the account root; a real role or user whose
# identity policies allow "*" on "*" with no Deny statement and no
# permissions boundary (AdministratorAccess alone); a Kubernetes subject
# bound to every verb on every resource cluster-wide (cluster-admin), or
# one that escalated to that cluster-wide. An admin of one namespace is
# not one. Whatever the status (the severity is the worst case); never a
# posture rule; the formula's factors (impact, classification) stay.
ADMIN_FLOOR = 450


def floored(f):
    if f["score"] >= ADMIN_FLOOR:
        return f
    return {**f, "score": ADMIN_FLOOR, "severity": "high"}


ADMIN_ACCESS = "arn:aws:iam::aws:policy/AdministratorAccess"
# An AWS managed policy ARN that is not in the vendored snapshot (a test
# guards that), standing for one AWS published after the snapshot was taken.
# Until the 2026-11-23 refresh the variant used ReadOnlyAccess, which the
# snapshot now holds.
NOT_IN_SNAPSHOT = "arn:aws:iam::aws:policy/DarbExampleNotInSnapshot"


def posture(rule, resource, score, severity, defaults=None):
    return {"rule": rule, "resource": resource, "score": score, "severity": severity, "defaults_used": defaults or []}


def decrypt_cut(principal, key, jewel):
    # Under a derived read the cut is the cheaper underlying edge. Phase 6
    # review, round 5: alternative_fix is the cheapest complete cut sharing
    # no edge with the chosen one, RUNS_AS excluded (SCORING.md 4.3); for
    # these paths that is the other underlying edge (the read, 3), cheaper
    # than the IRSA or Pod Identity trust (5 or 7).
    return [f"CAN_DECRYPT[for {jewel}] {principal} -> {key}"], [f"CAN_READ {principal} -> {jewel}"]


def pii_decrypt_fixes(cut, alt):
    # The PII key fixtures (scenarios 1, 4, 4b, 5, 7, 8, 16, 17), read by hand
    # from their Terraform: the role grants kms:Decrypt (on "*" or on the key
    # ARN) with no kms:EncryptionContext condition, a broad grant: narrow,
    # identity side, 1. aws_kms_key.pii has no policy, so the AWS default key
    # policy applies (Principal: the account root, kms:*), also broad: narrow,
    # key policy, 2. The read is s3:GetObject on the PII bucket's objects
    # ("<bucket ARN>/*"), an explicit grant: revoke, identity side, 3; the
    # bucket has no policy, so the read has no other side.
    return {"fix": [step(cut[0], "identity", "narrow", 1)],
            "other_side": [step(cut[0], "resource", "narrow", 2)],
            "alternative_detail": [step(alt[0], "identity", "revoke", 3)]}


# Scenario 1 path (SCORING.md 1.4): public LoadBalancer (exposure 1000), 3 edges
# (hops 810), no preconditions, all high: likelihood 810; impact pii 900 x
# blast radius 1000 (one jewel) = 900; score 810 x 900 / 1000 = 729, critical.
def classic(entry=API, sa=SA_API, role=ROLE, defaults=None, also_fixes=None):
    cut, alt = decrypt_cut(role, PII_KEY, PII)
    return path_finding("DARB-PATH-001", entry, PII,
                        [f"RUNS_AS {sa}", f"ASSUMES {role}", f"CAN_READ_PLAINTEXT {PII}"],
                        729, "critical", cut, alt, defaults=IRSA_DEFAULTS if defaults is None else defaults,
                        also_fixes=also_fixes, **pii_decrypt_fixes(cut, alt))


# DARB-POST-007: base medium 350, confidence medium 700: 350 x 700 / 1000 = 245, low.
def no_default_deny(ns):
    return posture("DARB-POST-007", ns, 245, "low")


# DARB-POST-006: base medium 350, confidence high: 350, medium.
def rotation_off(key, defaulted=True):
    return posture("DARB-POST-006", key, 350, "medium", [ROTATION_DEFAULT] if defaulted else [])


ABSENT_PII = [{"rule": "DARB-PATH-001", "jewel": PII}, {"rule": "DARB-PATH-002", "jewel": PII}]

E = {}

# 1 - IRSA -> role -> kms:Decrypt on * -> CMK -> PII bucket.
# Cut (fourth Phase 4 review, SCORING.md 4.1): kms:Decrypt on "*" with no
# encryption context is broad: narrow it, identity side, cost 1. The read is
# s3:GetObject on the PII bucket's objects, an explicit grant (revoke, 3), so
# the decrypt is cheaper and no tie rule is needed.
E["01_classic/vulnerable"] = {"derived_from": "13.2 row 1; 13.1",
                              "findings": [classic(),
                                           no_default_deny(NS_PAYMENTS)]}

# Unclassified data stores (DESIGN.md 5, SCORING.md 1.2; added after
# v0.1.0-rc.1). A bucket, a Secrets Manager secret, an SSM SecureString
# parameter or a Kubernetes Secret with no classification is a crown jewel
# of classification `unclassified`, value 400 (as internal). Blast radius
# counts classified jewels only, so a path to it has blast radius 1000
# when the entry reaches no classified jewel; posture rules do not apply
# to it; a declared intended_access pair is not reported. The scan states
# the stores in one coverage note; crown_jewels.unclassified: ignore drops
# them and says so.
RECEIPTS = "arn:aws:s3:::acme-payment-receipts"
UNCLASSIFIED = "Unclassified data stores"


def unclassified_note(*names):
    return {"subject": UNCLASSIFIED, "contains": [
        f"{len(names)} data store{'s have' if len(names) > 1 else ' has'} no classification; treated as `unclassified`",
        "tag them or list them in `crown_jewels.explicit`", *names]}


def ignored_note(*names):
    return {"subject": UNCLASSIFIED, "contains": [
        f"{len(names)} data store{'s have' if len(names) > 1 else ' has'} no classification and "
        f"{'were' if len(names) > 1 else 'was'} not scanned (`crown_jewels.unclassified: ignore`)", *names]}


# Scenario 1 fixed, and 17 fixed: api (public LoadBalancer, 1000) reads the
# receipts bucket, which has no classification: RUNS_AS, ASSUMES,
# CAN_READ_PLAINTEXT, 3 edges (810): likelihood 810; impact unclassified
# 400 x blast radius 1000 (no classified jewel reached) = 400; 810 x 400 =
# 324, medium. The receipts bucket's encryption configuration does not state
# bucket_key_enabled, so the Bucket Key setting is unknown (normalize/
# terraform) and S3's encryption context is either the bucket ARN (with a
# Bucket Key) or the object ARN (without): the role's DecryptReceipts grants
# kms:Decrypt only under StringEquals kms:EncryptionContext:aws:s3:arn = the
# bucket ARN, so it allows under the first and not the second (scenarios
# 2a and 2c). The decrypt needs an unknown allow: unconfirmed, confidence
# low, worst case 324; undecided names the Bucket Key setting and how to
# state it (DESIGN.md 6.2: every unknown is named with what resolves it).
# Cut (SCORING.md 4.1): the decrypt's identity side is DecryptReceipts,
# explicit (Action kms:Decrypt, a context condition naming the bucket's
# ARN): revoke, 3; aws_kms_key.receipts has no policy, so the AWS default
# key policy applies (Principal: the account root, kms:*): broad, narrow,
# key policy, 2. The decrypt costs 2. The read is s3:GetObject on
# "<receipts ARN>/*", explicit: revoke, identity, 3, and the bucket has no
# policy. The derived read is cut at the decrypt (2 < 3), key policy side;
# the other side is the identity revoke. The alternative sharing no edge is
# the read (3), cheaper than the trust (IRSA, :sub exact: revoke, 7; Pod
# Identity, Principal pods.eks.amazonaws.com exact: revoke, 7).
def receipts_path(defaults):
    cut, alt = decrypt_cut(ROLE, RECEIPTS_KEY, RECEIPTS)
    return path_finding("DARB-PATH-001", API, RECEIPTS,
                        [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {RECEIPTS}"],
                        324, "medium", cut, alt, confirmed=False, confidence="low", defaults=defaults,
                        undecided=["Bucket Key", "bucket_key_enabled"],
                        fix=[step(cut[0], "resource", "narrow", 2)],
                        other_side=[step(cut[0], "identity", "revoke", 3)],
                        alternative_detail=[step(alt[0], "identity", "revoke", 3)])


E["01_classic/fixed"] = {"derived_from": "13.2 row 1 fixed: reads only the receipts bucket, decrypt scoped by encryption context; "
                                         "the receipts bucket has no classification",
                         "findings": [receipts_path(IRSA_DEFAULTS), rotation_off(RECEIPTS_KEY), no_default_deny(NS_PAYMENTS)],
                         "absent": ABSENT_PII, "notes": [unclassified_note(RECEIPTS)]}

# 2 - split in the Phase 4 review into 2a, 2b, 2c. Read + decrypt on A
# only; A is intended access; nothing reaches B. The decrypt grant must use
# the encryption context S3 actually sends: the bucket ARN with an S3
# Bucket Key, the object ARN without one (S3 User Guide, Encryption context).
def intended(status):
    return [{"principal": API, "action": "s3:GetObject", "resource": "arn:aws:s3:::acme-payment-receipts/*", "status": status}]


SCENARIO2 = {
    "02a_ec_bucket_key": ("13.2 row 2a: Bucket Key on, StringEquals on bucket A's ARN", "verified", "verified"),
    "02b_ec_object_arn": ("13.2 row 2b: no Bucket Key, StringLike on arn:aws:s3:::A/*", "verified", "verified"),
    "02c_ec_mismatch": ("13.2 row 2c: no Bucket Key, StringEquals on bucket A's ARN: the declared access is not satisfied", "not-satisfied", "verified"),
}
for name, (why, vulnerable, fixed) in SCENARIO2.items():
    for v, status in (("vulnerable", vulnerable), ("fixed", fixed)):
        E[f"{name}/{v}"] = {
            "derived_from": why + ("" if v == "vulnerable" else " (fixed)"),
            "findings": [rotation_off(RECEIPTS_KEY), no_default_deny(NS_PAYMENTS)],
            # The receipts bucket has no classification; api, its only
            # reader, reads it as declared: not reported.
            "absent": ABSENT_PII + [{"rule": "DARB-PATH-001", "jewel": RECEIPTS}],
            "intended_access": intended(status), "notes": [unclassified_note(RECEIPTS)]}

# 3 - decrypt on B's key only with another bucket's encryption context: no path.
for v in ("vulnerable", "fixed"):
    E[f"03_ec_other_bucket/{v}"] = {"derived_from": f"13.2 row 3 ({v})",
                                    "findings": [no_default_deny(NS_PAYMENTS)], "absent": ABSENT_PII}

# 4, 5 - wildcard :sub / :aud only: a path from every service account's
# workload. tools/debug runs as tools/default, not exposed (exposure 400):
# likelihood 400 x 810 = 324; 324 x 900 = 291, medium.
# DARB-POST-001: base high 600, confidence high: 600, high.
NS_TOOLS = f"k8s:{PROD}//Namespace/tools"
for n, row in (("04_wildcard_sub", 4), ("05_aud_only", 5)):
    cut, alt = decrypt_cut(ROLE, PII_KEY, PII)
    debug = path_finding("DARB-PATH-001", f"k8s:{PROD}/tools/Deployment/debug", PII,
                         [f"RUNS_AS k8s:{PROD}/tools/ServiceAccount/default", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                         291, "medium", cut, alt, defaults=IRSA_DEFAULTS, **pii_decrypt_fixes(cut, alt))
    E[f"{n}/vulnerable"] = {"derived_from": f"13.2 row {row}",
                            "findings": [classic(), debug, posture("DARB-POST-001", ROLE, 600, "high"),
                                         no_default_deny(NS_PAYMENTS), no_default_deny(NS_TOOLS)]}
    E[f"{n}/fixed"] = {"derived_from": f"13.2 row {row} fixed: :sub pinned to payments/api",
                       "findings": [classic(), no_default_deny(NS_PAYMENTS), no_default_deny(NS_TOOLS)],
                       "absent": [{"rule": "DARB-PATH-001", "entry": f"k8s:{PROD}/tools/Deployment/debug", "jewel": PII},
                                  {"rule": "DARB-POST-001", "resource": ROLE}]}

# 4b - added in the Phase 4 review: a service account without annotation
# whose Role may create pods in its namespace mints an sts.amazonaws.com
# token for itself (RUNS_AS[k8s-token], then ASSUMES via the minted token)
# and the wildcard trust accepts it. Phase 6 review: the pod's own token and
# a token minted for its own account are not another identity (DESIGN.md
# 7.2), so the path is DARB-PATH-001 (it was DARB-PATH-002). builder is not exposed (400),
# 3 edges (810): 324; 324 x 900 = 291, medium. The token is mounted by
# default; the OIDC provider is not in the input, so its audience is the
# documented sts.amazonaws.com.
BUILDER = f"k8s:{PROD}/tools/Deployment/builder"
NS_TOOLS_4B = f"k8s:{PROD}//Namespace/tools"
cut, alt = decrypt_cut(ROLE, PII_KEY, PII)
# Phase 6 review, round 6: builder's own token is a revoke (its Role's
# create-pods binding is used on the path): workload, 5; the read (revoke,
# 3) is the cheapest cut sharing no edge with the decrypt.
E["04b_create_pods_wildcard/vulnerable"] = {"derived_from": "13.2 row 4b (Phase 4 review)", "findings": [
    path_finding("DARB-PATH-001", BUILDER, PII,
                 [f"RUNS_AS[k8s-token] k8s:{PROD}/tools/ServiceAccount/builder", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                 291, "medium", cut, alt, defaults=[OIDC_DEFAULT, AUTOMOUNT_DEFAULT], **pii_decrypt_fixes(cut, alt)),
    posture("DARB-POST-001", ROLE, 600, "high"),
    posture("DARB-POST-004", BUILDER, 350, "medium", [AUTOMOUNT_DEFAULT]),
    no_default_deny(NS_TOOLS_4B)]}
E["04b_create_pods_wildcard/fixed"] = {"derived_from": "13.2 row 4b fixed: :sub pinned to payments/api", "findings": [
    posture("DARB-POST-004", BUILDER, 350, "medium", [AUTOMOUNT_DEFAULT]), no_default_deny(NS_TOOLS_4B)],
    "absent": [{"rule": "DARB-PATH-001", "entry": BUILDER, "jewel": PII}, {"rule": "DARB-POST-001", "resource": ROLE}]}

# 6 - sts:AssumeRole on * -> AdministratorAccess role in account B -> PII in B.
# 4 edges (hops 729), exposure 1000: likelihood 729; 729 x 900 = 656, high.
B = "444455556666"
ADMIN = f"arn:aws:iam::{B}:role/analytics-admin"
WAREHOUSE = "arn:aws:s3:::acme-analytics-warehouse"
WAREHOUSE_KEY = f"arn:aws:kms:us-east-1:{B}:key/tf-aws_kms_key.warehouse"
# Cut (third Phase 4 review, SCORING.md 4.2): analytics-admin can rewrite its
# own policies, the warehouse key policy and the bucket policy, so no cut after
# it holds. The cut is the hop into it, identity side, cost 1: remove
# sts:AssumeRole from payments-api (sts:AssumeRole on "*" is broad: narrow it
# to the roles it needs); the trust side, cost 5, is the other fix. No derived edge is cut, so no alternative_fix.
CHAIN = f"ASSUMES {ROLE} -> {ADMIN}"
# Phase 6 review, dominance (DESIGN.md 8): analytics-admin can rewrite its
# own policies (AdministratorAccess), but it already reads the warehouse
# directly, confirmed: that escalation is dominated, no DARB-PATH-002, and
# nothing else for also_fixes to name.
# Phase 6 review, rounds 5-6: the cheapest cut sharing no edge with CHAIN.
# After analytics-admin: its read of the warehouse and its escalation to
# "role with any permission" (iam:PutRolePolicy / AttachRolePolicy on
# itself; the dominated path, which this cut must break too, DESIGN.md 8)
# all come from AdministratorAccess alone. AWS owns it: it cannot be
# narrowed, only detached: identity, revoke, one change breaking all three
# edges, priced at the dearest revoke among them (CAN_ESCALATE, 4). The
# bucket has no policy and admin may rewrite the key policy: no resource
# side. The derived edge names the decrypt (the read and the decrypt cost
# the same). Nothing after the synthetic node is cuttable; admin may pass no
# role to a service, and IAM writes cannot reach another account's role
# (DESIGN.md 7.2, update-trust: same account only). So: detach, 4, against
# the IRSA trust (revoke, 7).
ADMIN_DECRYPT = f"CAN_DECRYPT[for {WAREHOUSE}] {ADMIN} -> {WAREHOUSE_KEY}"
ADMIN_ESCALATE = f"CAN_ESCALATE[iam:modify-policy] {ADMIN} -> {ADMIN}"
E["06_role_chain_cross_account/vulnerable"] = {"derived_from": "13.2 row 6", "findings": [
    path_finding("DARB-PATH-001", API, WAREHOUSE,
                 [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"ASSUMES {ADMIN}", f"CAN_READ_PLAINTEXT {WAREHOUSE}"],
                 656, "high", [CHAIN], [ADMIN_DECRYPT, ADMIN_ESCALATE, f"CAN_READ {ADMIN} -> {WAREHOUSE}"], defaults=IRSA_DEFAULTS,
                 fix=[step(CHAIN, "identity", "narrow", 1)],
                 # analytics-admin's trust names Principal arn:aws:iam::111122223333:root,
                 # an account: broad, narrow, trust side, 5.
                 other_side=[step(CHAIN, "trust", "narrow", 5)],
                 # Item 43 (approved): the detach is one change, one step
                 # at 4, naming the three edges of this finding it breaks
                 # (the read too, which the derived edge's decrypt named).
                 alternative_detail=[step(ADMIN_DECRYPT, "identity", "revoke", 4, ADMIN_ACCESS,
                                          edges=[ADMIN_DECRYPT, ADMIN_ESCALATE, f"CAN_READ {ADMIN} -> {WAREHOUSE}"])]),
    rotation_off(WAREHOUSE_KEY), no_default_deny(NS_PAYMENTS)]}
E["06_role_chain_cross_account/fixed"] = {"derived_from": "13.2 row 6 fixed: AssumeRole scoped to one role in account A",
                                          "findings": [rotation_off(WAREHOUSE_KEY), no_default_deny(NS_PAYMENTS)],
                                          "absent": [{"rule": "DARB-PATH-001", "jewel": WAREHOUSE}]}

# 7 - iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction -> role reading PII.
# 4 edges, exposure 1000: 729 x 900 = 656, high.
PROCESSOR = f"arn:aws:iam::{ACCT}:role/data-processor"
cut, alt = decrypt_cut(PROCESSOR, PII_KEY, PII)
# Phase 6 review, round 5: the cheapest cut sharing no edge with the
# decrypt is the escalation itself: payments-api's iam:PassRole on "*",
# broad: narrow, identity, 2 (data-processor's trust names
# lambda.amazonaws.com exactly: revoke, trust, 7); the read costs 3.
PASS = f"CAN_ESCALATE[iam:passrole:lambda] {ROLE} -> {PROCESSOR}"
E["07_passrole_lambda/vulnerable"] = {"derived_from": "13.2 row 7", "findings": [
    path_finding("DARB-PATH-002", API, PII,
                 [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_ESCALATE {PROCESSOR}", f"CAN_READ_PLAINTEXT {PII}"],
                 656, "high", cut, [PASS], defaults=IRSA_DEFAULTS,
                 **{**pii_decrypt_fixes(cut, alt), "alternative_detail": [step(PASS, "identity", "narrow", 2)]}),
    no_default_deny(NS_PAYMENTS)]}
E["07_passrole_lambda/fixed"] = {"derived_from": "13.2 row 7 fixed: PassRole scoped and conditioned, no InvokeFunction",
                                 "findings": [no_default_deny(NS_PAYMENTS)], "absent": ABSENT_PII}

# 8 - RBAC create pods in payments; SA api there has an IRSA role reading PII.
# ci-runner (not exposed, 400) uses its mounted token (automount: default true),
# creates a pod as api, which assumes the role: 4 edges (729):
# 400 x 729 = 291; 291 x 900 = 261, medium.
# The api workload's own read of PII (scenario 1 shape, 729) is in both variants.
# DARB-POST-004 on ci-runner: base medium 350, confidence high: 350, medium.
CI = f"k8s:{PROD}/payments/Deployment/ci-runner"
SA_CI = f"k8s:{PROD}/payments/ServiceAccount/ci"
cut, alt = decrypt_cut(ROLE, PII_KEY, PII)
# Phase 6 review: the cut of both findings is the same edge (the role's
# broad kms:Decrypt for PII): each also fixes the other. Round 6: for ci,
# the cheapest cut sharing no edge with it is the read (revoke, 3); ci's
# own token (revoke, its binding is used: 5) and the create-pods binding
# (5) are dearer.
E["08_rbac_create_pods/vulnerable"] = {"derived_from": "13.2 row 8", "findings": [
    classic(also_fixes=[{"rule": "DARB-PATH-002", "entry": CI, "jewel": PII}]),
    path_finding("DARB-PATH-002", CI, PII,
                 [f"RUNS_AS[k8s-token] {SA_CI}", f"CAN_ESCALATE {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                 261, "medium", cut, alt, defaults=IRSA_DEFAULTS + [AUTOMOUNT_DEFAULT],
                 also_fixes=[{"rule": "DARB-PATH-001", "entry": API, "jewel": PII}], **pii_decrypt_fixes(cut, alt)),
    posture("DARB-POST-004", CI, 350, "medium", [AUTOMOUNT_DEFAULT]),
    no_default_deny(NS_PAYMENTS)]}
E["08_rbac_create_pods/fixed"] = {"derived_from": "13.2 row 8 fixed: get/list/watch only", "findings": [
    classic(), posture("DARB-POST-004", CI, 350, "medium", [AUTOMOUNT_DEFAULT]), no_default_deny(NS_PAYMENTS)],
    "absent": [{"rule": "DARB-PATH-002", "entry": CI, "jewel": PII}]}

# 9 - hostNetwork DaemonSet + IMDSv1 -> node role -> s3:GetObject on * -> SSE-S3 PII.
# Not exposed (400), 2 edges (900), NODE_ROLE precondition known satisfied (900):
# 400 x 900 = 360; 360 x 900 = 324; x confidence 1000 = 324; 324 x 900 = 291, medium.
# The bucket states no encryption: SSE-S3 by documented default.
# DARB-POST-002: base high 600: high.
NODE = f"arn:aws:iam::{ACCT}:role/eks-node"
EXPORTS = "arn:aws:s3:::acme-customer-exports"
NS_MON = f"k8s:{PROD}//Namespace/monitoring"
IMDS_EDGE = f"NODE_ROLE k8s:{PROD}/monitoring/DaemonSet/node-monitor -> {NODE}"
E["09_hostnetwork_imds/vulnerable"] = {"derived_from": "13.2 row 9", "findings": [
    path_finding("DARB-PATH-001", f"k8s:{PROD}/monitoring/DaemonSet/node-monitor", EXPORTS,
                 [f"NODE_ROLE {NODE}", f"CAN_READ_PLAINTEXT {EXPORTS}"], 291, "medium",
                 [f"CAN_READ {NODE} -> {EXPORTS}"], [IMDS_EDGE], defaults=[S3_DEFAULT],
                 # The node role grants s3:GetObject on "*": broad, narrow, identity, 1.
                 # The exports bucket has no policy and no KMS key: no other side.
                 # Round 5: the only other edge is NODE_ROLE; the pod uses the host
                 # network, so the hop limit does not stop it and the node group's
                 # nodes do not keep pods out (hop limit 2): the endpoint off, node,
                 # revoke, 5 (SCORING.md 4.1).
                 fix=[step(f"CAN_READ {NODE} -> {EXPORTS}", "identity", "narrow", 1)], other_side=[],
                 alternative_detail=[step(IMDS_EDGE, "node", "revoke", 5)]),
    posture("DARB-POST-002", f"eks-nodegroup:{PROD}/default", 600, "high"),
    no_default_deny(NS_MON)]}
E["09_hostnetwork_imds/fixed"] = {"derived_from": "13.2 row 9 fixed: IMDSv2 required, hop limit 1, no hostNetwork",
                                  "findings": [no_default_deny(NS_MON)],
                                  "absent": [{"rule": "DARB-PATH-001", "jewel": EXPORTS},
                                             {"rule": "DARB-POST-002", "resource": f"eks-nodegroup:{PROD}/default"}]}

# 10 - decrypt only from a key policy with aws:PrincipalOrgID, org not configured:
# UNKNOWN, and it needs an unknown allow (the key policy's condition):
# unconfirmed, confidence low. Phase 6 review: the score is the worst case,
# the org ID matching: 1000 x 810 = 810; 810 x 900 = 729, critical (it was
# 291, medium, when confidence was a factor).
# Cut: the role has no kms:Decrypt of its own; the key policy grants it to
# Principal "*" only under aws:PrincipalOrgID, which is unknown (no
# organization configured): the side rests only on an unknown Allow, so its
# fix is resolve, 0, assume: {"aws:PrincipalOrgID": [...]} in darb.yaml
# (Phase 6 review, round 7; it was narrow, key policy, 2): no patch, as in
# Phase 5. The alternative is the read, an explicit s3:GetObject on the
# bucket's objects: revoke, identity side, 3.
SHARED_KEY = f"arn:aws:kms:us-east-1:{ACCT}:key/tf-aws_kms_key.shared"
ORG_ASSUME = 'assume: {"aws:PrincipalOrgID": [...]} in darb.yaml'
cut, alt = decrypt_cut(ROLE, SHARED_KEY, PII)
E["10_kms_principal_org_id/vulnerable"] = {"derived_from": "13.2 row 10 (no organization ID configured)", "findings": [
    path_finding("DARB-PATH-001", API, PII, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                 729, "critical", cut, alt, confirmed=False, confidence="low", defaults=IRSA_DEFAULTS,
                 undecided=["aws:PrincipalOrgID"],
                 fix=[step(cut[0], "resource", "resolve", 0, resolve=ORG_ASSUME)], other_side=[],
                 alternative_detail=[step(alt[0], "identity", "revoke", 3)]),
    rotation_off(SHARED_KEY), no_default_deny(NS_PAYMENTS)]}
E["10_kms_principal_org_id/fixed"] = {"derived_from": "13.2 row 10 fixed: key policy names the reporter role",
                                      "findings": [rotation_off(SHARED_KEY), no_default_deny(NS_PAYMENTS)],
                                      "absent": ABSENT_PII}

# 11 - scenario 1 grants plus a boundary Deny: no path.
for v in ("vulnerable", "fixed"):
    E[f"11_boundary_deny/{v}"] = {"derived_from": f"13.2 row 11 ({v})",
                                  "findings": [no_default_deny(NS_PAYMENTS)], "absent": ABSENT_PII}

# 12 - anonymous read: 1 edge, exposure 1000: likelihood 1000; 1000 x 900 = 900,
# critical. Cut: CAN_READ granted to a public principal, cost 2.
# DARB-POST-005: base high 600: high.
LEADS = "arn:aws:s3:::acme-marketing-leads"
E["12_public_bucket/vulnerable"] = {"derived_from": "13.2 row 12", "findings": [
    path_finding("DARB-PATH-003", "anonymous", LEADS, [f"CAN_READ_PLAINTEXT {LEADS}"], 900, "critical",
                 [f"CAN_READ anonymous -> {LEADS}"], defaults=[S3_DEFAULT],
                 # The bucket policy grants Principal "*": broad, narrow, bucket policy, 2.
                 # The anonymous caller has no identity policy: no other side.
                 # Round 5: the path is that one edge: no other cut, no alternative.
                 fix=[step(f"CAN_READ anonymous -> {LEADS}", "resource", "narrow", 2)], other_side=[], alternative_detail=[]),
    posture("DARB-POST-005", LEADS, 600, "high")]}
# 12/account_block (DESIGN.md 12.1 priority 2; Phase 7): the vulnerable
# variant plus aws_s3_account_public_access_block with
# restrict_public_buckets = true. S3 applies the most restrictive of the
# account and bucket settings (S3 User Guide, Blocking public access: "If
# the block public access settings for the access point, bucket, or account
# differ, then Amazon S3 applies the most restrictive combination of the
# access point, bucket, and account settings."), and RestrictPublicBuckets
# limits a bucket with a public policy to AWS service principals and the
# owner account's authorized users: the anonymous read is denied, no
# CAN_READ edge, no DARB-PATH-003; the bucket is effectively blocked, no
# DARB-POST-005. The policy still grants s3:GetObject to "*" with no
# condition, so DARB-POST-008 stays, but at medium 350 (item 12, approved:
# the anonymous caller reaches it only through an edge, which the account
# block removes; corrected from 600, high, which counted the anonymous
# caller for merely being an entry point; added with BROAD below).
E["12_public_bucket/account_block"] = {"derived_from": "DESIGN.md 12.1 priority 2: account-level Block Public Access on",
                                       "findings": [], "absent": [{"rule": "DARB-PATH-003", "jewel": LEADS},
                                                                  {"rule": "DARB-POST-005", "resource": LEADS}]}
E["12_public_bucket/fixed"] = {"derived_from": "13.2 row 12 fixed: Block Public Access on, policy names one role",
                               "findings": [], "absent": [{"rule": "DARB-PATH-003", "jewel": LEADS},
                                                          {"rule": "DARB-POST-005", "resource": LEADS}]}

# 13 - module + for_each -> 3 IRSA roles for 3 SAs, SSE-S3 PII bucket.
# Plan: CronJobs are not exposed (400), 3 edges (810): 400 x 810 = 324;
# 324 x 900 = 291, medium; cut CAN_READ (no decrypt under SSE-S3).
# Static: role names unresolved -> UNKNOWN that needs an unknown allow,
# unconfirmed, confidence low. Phase 6 review: worst case 324 x 900 = 291,
# medium (it was 116, low); exit 3 at default tolerance (the unconfirmed
# findings are below the default --fail-on high).
NS_ANALYTICS = f"k8s:{PROD}//Namespace/analytics"
def reader(name, static=False):
    role = f"arn:aws:iam::{ACCT}:role/reader-" + ("${darb:unresolved:each.value}" if static else name)
    trust = f"ASSUMES k8s:{PROD}/analytics/ServiceAccount/{name} -> {role}"
    if static:
        # Round 7: statically the trust's :sub (...:analytics:${each.value})
        # and the read's Resource (${var.bucket}/*) are unresolved: each edge
        # rests only on an unknown Allow, so each is resolved (0, --plan).
        # Equal cuts, one command each (--plan): closest to the entry, the
        # trust. A cut with a resolve step takes an alternative of known
        # steps only; the read is a resolve step too and RUNS_AS is never
        # offered: alternative_fix [] (SCORING.md 4.3).
        return path_finding("DARB-PATH-001", f"k8s:{PROD}/analytics/CronJob/{name}", PII,
                            [f"RUNS_AS k8s:{PROD}/analytics/ServiceAccount/{name}", f"ASSUMES {role}", f"CAN_READ_PLAINTEXT {PII}"],
                            291, "medium", [trust], [],
                            confirmed=False, confidence="low", defaults=IRSA_DEFAULTS,
                            fix=[step(trust, "trust", "resolve", 0, resolve="--plan")], other_side=[],
                            alternative_detail=[])
    return path_finding("DARB-PATH-001", f"k8s:{PROD}/analytics/CronJob/{name}", PII,
                        [f"RUNS_AS k8s:{PROD}/analytics/ServiceAccount/{name}", f"ASSUMES {role}", f"CAN_READ_PLAINTEXT {PII}"],
                        291, "medium", [f"CAN_READ {role} -> {PII}"], [trust],
                        confirmed=not static, confidence="low" if static else "high", defaults=IRSA_DEFAULTS,
                        # s3:GetObject on "arn:aws:s3:::${var.bucket}/*": the plan resolves it
                        # to the PII bucket's objects, explicit; statically var.bucket is
                        # unresolved, which cannot be shown broad (SCORING.md 4.1). Either
                        # way: revoke, identity, 3. SSE-S3 and no bucket policy: nothing else.
                        fix=[step(f"CAN_READ {role} -> {PII}", "identity", "revoke", 3)], other_side=[],
                        # Round 5: the only other cuttable edge is the IRSA trust; its :sub is
                        # system:serviceaccount:analytics:${each.value}, exact in the plan and
                        # unresolved statically (counts as explicit): revoke, trust, 7.
                        alternative_detail=[step(trust, "trust", "revoke", 7)])
READERS = ("etl", "bi", "ml")
E["13_module_for_each/vulnerable"] = {"derived_from": "13.2 row 13 (plan mode)",
                                      "findings": [reader(n) for n in READERS] + [no_default_deny(NS_ANALYTICS)]}
E["13_module_for_each/fixed"] = {"derived_from": "13.2 row 13 fixed (plan mode): roles read a non-PII bucket",
                                 "findings": [no_default_deny(NS_ANALYTICS)],
                                 "absent": [{"rule": "DARB-PATH-001", "jewel": PII}]}
STATIC = {}
for v, why in (("vulnerable", "13.2 row 13 (static mode)"),
               ("fixed", "13.2 row 13 (static mode): the module's var.bucket is not resolved statically, so the fixed roles' bucket is as unknown as the vulnerable ones'")):
    STATIC[f"13_module_for_each/{v}"] = {"derived_from": why, "exit_code": 3,
                                         "findings": [reader(n, static=True) for n in READERS] + [no_default_deny(NS_ANALYTICS)]}

# 14 - same role name (and bucket-name suffix) in two accounts, each role
# reading its own account's SSE-S3 bucket: two distinct nodes, two findings
# with distinct fingerprints, and (Phase 4 review, D) nothing crossing from
# one account to the other account's same-named resources. app-a and app-b
# are not exposed (400), 3 edges (810): 324; 324 x 900 = 291, medium; the
# cut is the read (SSE-S3, no decrypt). Both IRSA paths rely on the
# documented audience defaults.
def own(acct, sa):
    role, bucket = f"arn:aws:iam::{acct}:role/app", f"arn:aws:s3:::data-{acct}"
    trust = f"ASSUMES k8s:{PROD}/apps/ServiceAccount/{sa} -> {role}"
    return path_finding("DARB-PATH-001", f"k8s:{PROD}/apps/Deployment/{sa}", bucket,
                        [f"RUNS_AS k8s:{PROD}/apps/ServiceAccount/{sa}", f"ASSUMES {role}", f"CAN_READ_PLAINTEXT {bucket}"],
                        291, "medium", [f"CAN_READ {role} -> {bucket}"], [trust], defaults=IRSA_DEFAULTS,
                        # The inline policy "data" grants s3:GetObject on "arn:aws:s3:::data-<acct>/*":
                        # explicit, revoke, identity, 3. SSE-S3, no bucket policy: nothing else.
                        # Round 5: the IRSA trust's :sub is system:serviceaccount:apps:<sa>
                        # exactly: revoke, trust, 7.
                        fix=[step(f"CAN_READ {role} -> {bucket}", "identity", "revoke", 3)], other_side=[],
                        alternative_detail=[step(trust, "trust", "revoke", 7)])
NO_CROSSING = [
    {"from": f"arn:aws:iam::{ACCT}:role/app", "to": f"arn:aws:s3:::data-{B}"},
    {"from": f"arn:aws:iam::{B}:role/app", "to": f"arn:aws:s3:::data-{ACCT}"},
    {"from": f"k8s:{PROD}/apps/ServiceAccount/app-a", "to": f"arn:aws:iam::{B}:role/app"},
    {"from": f"k8s:{PROD}/apps/ServiceAccount/app-b", "to": f"arn:aws:iam::{ACCT}:role/app"},
]
CROSS_ABSENT = [
    {"rule": "DARB-PATH-001", "entry": f"k8s:{PROD}/apps/Deployment/app-a", "jewel": f"arn:aws:s3:::data-{B}"},
    {"rule": "DARB-PATH-001", "entry": f"k8s:{PROD}/apps/Deployment/app-b", "jewel": f"arn:aws:s3:::data-{ACCT}"},
]
NS_APPS = f"k8s:{PROD}//Namespace/apps"
E["14_same_names_two_accounts/vulnerable"] = {"derived_from": "13.2 row 14 (entries added in the Phase 4 review)", "distinct_fingerprints": True,
                                              "findings": [own(ACCT, "app-a"), own(B, "app-b"), no_default_deny(NS_APPS)],
                                              "absent": CROSS_ABSENT, "no_edges": NO_CROSSING}
E["14_same_names_two_accounts/fixed"] = {"derived_from": "13.2 row 14 fixed: account 444455556666's role can only list",
                                         "findings": [own(ACCT, "app-a"), no_default_deny(NS_APPS)],
                                         "absent": CROSS_ABSENT + [{"rule": "DARB-PATH-001", "jewel": f"arn:aws:s3:::data-{B}"}],
                                         "no_edges": NO_CROSSING}

# 18 - two clusters named prod in one account, in eu-west-1 and us-east-1
# (Phase 6: cluster identity by ARN). Each has the service account apps/app,
# annotated with a different role: app-eu trusts the eu-west-1 cluster's
# OIDC issuer, app-us the us-east-1 one, each for
# system:serviceaccount:apps:app; each role reads its own region's SSE-S3
# PII bucket. The two clusters' objects have different identities (their
# keys are their ARNs), so: two paths, nothing crossing between the
# clusters, and no coverage gap (exit 0: both paths are medium, below
# --fail-on high). Same arithmetic as scenario 14: not exposed (400), 3
# edges (810): 324; x 900 = 291, medium; the cut is the explicit read
# (revoke, identity, 3); IRSA relies on the documented audience defaults.
EUW1 = f"arn:aws:eks:eu-west-1:{ACCT}:cluster/prod"
USE1 = f"arn:aws:eks:us-east-1:{ACCT}:cluster/prod"


def regional(cluster, region):
    role, bucket = f"arn:aws:iam::{ACCT}:role/app-{region}", f"arn:aws:s3:::data-{region}"
    trust = f"ASSUMES k8s:{cluster}/apps/ServiceAccount/app -> {role}"
    return path_finding("DARB-PATH-001", f"k8s:{cluster}/apps/Deployment/app", bucket,
                        [f"RUNS_AS k8s:{cluster}/apps/ServiceAccount/app", f"ASSUMES {role}", f"CAN_READ_PLAINTEXT {bucket}"],
                        291, "medium", [f"CAN_READ {role} -> {bucket}"], [trust], defaults=IRSA_DEFAULTS,
                        # The inline policy grants s3:GetObject on "arn:aws:s3:::data-<region>/*":
                        # explicit, revoke, identity, 3. SSE-S3, no bucket policy: nothing else.
                        # Round 5: each role's trust pins system:serviceaccount:apps:app on
                        # its own cluster's issuer: revoke, trust, 7.
                        fix=[step(f"CAN_READ {role} -> {bucket}", "identity", "revoke", 3)], other_side=[],
                        alternative_detail=[step(trust, "trust", "revoke", 7)])


TWO_PROD_NO_CROSSING = [
    {"from": f"k8s:{EUW1}/apps/ServiceAccount/app", "to": f"arn:aws:iam::{ACCT}:role/app-us"},
    {"from": f"k8s:{USE1}/apps/ServiceAccount/app", "to": f"arn:aws:iam::{ACCT}:role/app-eu"},
    {"from": f"arn:aws:iam::{ACCT}:role/app-eu", "to": "arn:aws:s3:::data-us"},
    {"from": f"arn:aws:iam::{ACCT}:role/app-us", "to": "arn:aws:s3:::data-eu"},
]
TWO_PROD_CROSS_ABSENT = [
    {"rule": "DARB-PATH-001", "entry": f"k8s:{EUW1}/apps/Deployment/app", "jewel": "arn:aws:s3:::data-us"},
    {"rule": "DARB-PATH-001", "entry": f"k8s:{USE1}/apps/Deployment/app", "jewel": "arn:aws:s3:::data-eu"},
]
TWO_PROD_NS = [no_default_deny(f"k8s:{EUW1}//Namespace/apps"), no_default_deny(f"k8s:{USE1}//Namespace/apps")]
E["18_same_cluster_name_two_regions/vulnerable"] = {
    "derived_from": "Phase 6 instruction: two clusters named prod in two regions", "distinct_fingerprints": True, "exit_code": 0,
    "findings": [regional(EUW1, "eu"), regional(USE1, "us")] + TWO_PROD_NS,
    "absent": TWO_PROD_CROSS_ABSENT, "no_edges": TWO_PROD_NO_CROSSING}
E["18_same_cluster_name_two_regions/fixed"] = {
    "derived_from": "Phase 6 instruction, fixed: the us-east-1 role can only list its bucket", "exit_code": 0,
    "findings": [regional(EUW1, "eu")] + TWO_PROD_NS,
    "absent": TWO_PROD_CROSS_ABSENT + [{"rule": "DARB-PATH-001", "jewel": "arn:aws:s3:::data-us"}],
    "no_edges": TWO_PROD_NO_CROSSING}

# 15 - empty input: exit 3, nothing collected, never "0 findings".
E["15_empty_input/vulnerable"] = {"derived_from": "13.2 row 15", "exit_code": 3, "collected": 0, "findings": []}
E["15_empty_input/fixed"] = {"derived_from": "13.2 row 15 fixed: one namespace manifest, no workloads", "findings": []}

# 16 - malformed YAML and HCL next to a valid copy of scenario 1.
E["16_malformed_inputs/vulnerable"] = {"derived_from": "13.2 row 16",
                                       "parse_errors": ["k8s/broken.yaml", "terraform/broken.tf"],
                                       "findings": [classic(), no_default_deny(NS_PAYMENTS)]}
E["16_malformed_inputs/fixed"] = {"derived_from": "13.2 row 16 fixed: valid files only",
                                  "findings": [classic(), no_default_deny(NS_PAYMENTS)]}

# 17 - scenario 1 through EKS Pod Identity.
E["17_pod_identity_classic/vulnerable"] = {"derived_from": "13.2 row 17", "findings": [classic(defaults=POD_IDENTITY_DEFAULTS), no_default_deny(NS_PAYMENTS)]}
E["17_pod_identity_classic/fixed"] = {"derived_from": "13.2 row 17 fixed (as scenario 1 fixed)",
                                      "findings": [receipts_path(POD_IDENTITY_DEFAULTS), rotation_off(RECEIPTS_KEY), no_default_deny(NS_PAYMENTS)],
                                      "absent": ABSENT_PII, "notes": [unclassified_note(RECEIPTS)]}


# DARB-POST-008 (Phase 5 review): a broad grant of a sensitive action.
# Derived by hand from each fixture's policies, before the rule existed:
# an Allow of kms:Decrypt, sts:AssumeRole, iam:PassRole, s3:GetObject,
# secretsmanager:GetSecretValue or ssm:GetParameter (or a wildcard covering
# one) on every resource ("*"), with no condition or only organization /
# account conditions, that the principal's permissions boundary does not
# take away; or a resource policy granting one to Principal "*" under the
# same conditions. One finding per principal or resource: base high 600,
# confidence high: 600, high.
def broad_grant(resource, reachable=True):
    # Phase 5 follow-up: graded by reachability. High (600) when an entry
    # point reaches the principal holding the grant (a workload directly,
    # IRSA, Pod Identity, CAN_ESCALATE, an ASSUMES chain; for a grant to
    # every principal, any reached principal, or the anonymous caller when
    # it has no condition); medium (base 350, confidence high: 350) when no
    # path reaches it: real accounts hold intended admin roles.
    return posture("DARB-POST-008", resource, 600 if reachable else 350, "high" if reachable else "medium")


ADMIN_ROLE = "arn:aws:iam::444455556666:role/analytics-admin"
BROAD = {
    "01_classic/vulnerable": [ROLE],                          # kms:Decrypt on "*"
    "06_role_chain_cross_account/vulnerable": [ROLE, ADMIN_ROLE],  # sts:AssumeRole on "*"; AdministratorAccess
    # AdministratorAccess stays, but payments-api may assume only
    # role/reporting (not in the input): no entry reaches the admin: medium.
    "06_role_chain_cross_account/fixed": [(ADMIN_ROLE, False)],
    "07_passrole_lambda/vulnerable": [ROLE],                  # iam:PassRole on "*"
    "09_hostnetwork_imds/vulnerable": [NODE],                 # s3:GetObject on "*"
    # The fixed variant fixes IMDS only: IMDSv2, hop limit 1, no hostNetwork
    # leave no NODE_ROLE edge, so no entry reaches the node role: medium.
    "09_hostnetwork_imds/fixed": [(NODE, False)],
    "10_kms_principal_org_id/vulnerable": [SHARED_KEY],       # key policy: Principal "*", org condition only
    "11_boundary_deny/vulnerable": [ROLE],                    # boundary allows everything else
    "12_public_bucket/vulnerable": [LEADS],                   # bucket policy: Principal "*"
    # Item 12 (approved): the account's RestrictPublicBuckets stops the
    # anonymous caller, so it has no edge to the bucket and does not reach
    # the grant: medium. Correction: the earlier "the account block does not
    # change it" counted the anonymous caller for merely being in the graph.
    "12_public_bucket/account_block": [(LEADS, False)],
    "16_malformed_inputs/vulnerable": [ROLE],                 # kms:Decrypt on "*"
    "16_malformed_inputs/fixed": [ROLE],                      # same role file
    "17_pod_identity_classic/vulnerable": [ROLE],             # kms:Decrypt on "*"
}
# 11 fixed: kms:Decrypt on "*" is written, but the boundary allows only
# sqs:* and logs:*, so the grant has no effect: no finding.
for variant, resources in BROAD.items():
    E[variant]["findings"] += [broad_grant(*r) if isinstance(r, tuple) else broad_grant(r) for r in resources]


# 19-21 - secrets as targets (Phase 6, DESIGN.md 7.3). Written before the
# engine read any of them.
#
# 19 - Secrets Manager. payments/api (public LoadBalancer, IRSA, as in
# scenario 1) reads the secret prod/db (DataClass secret) through
# secretsmanager:GetSecretValue on its exact ARN, and decrypts with
# kms:Decrypt on "*" (no encryption-context condition) under a customer
# managed key whose key policy is the default (the account root, kms:*).
# Exposure 1000, 3 edges (810): likelihood 810; secret 1000 x blast radius
# 1000 = 1000: 810, critical. The cut is the decrypt, broad: narrow,
# identity, 1; the key policy is broad too: narrow, resource side, 2; the
# alternative is the read, an explicit grant: revoke, identity, 3 (the
# secret has no resource policy: no other side). DARB-POST-008 on the
# role (kms:Decrypt on "*", reached from api): 600, high.
SECRET = f"arn:aws:secretsmanager:us-east-1:{ACCT}:secret:prod/db-aaaaaa"
SECRET_KEY = f"arn:aws:kms:us-east-1:{ACCT}:key/11111111-2222-3333-4444-555555555555"
# 20 - SSM SecureString: the same shape, ssm:GetParameter on the
# parameter's exact ARN, kms:Decrypt on "*" under a customer managed key.
PARAM = f"arn:aws:ssm:us-east-1:{ACCT}:parameter/prod/db/password"
PARAM_KEY = f"arn:aws:kms:us-east-1:{ACCT}:key/66666666-7777-8888-9999-000000000000"


def secret_target(jewel, key):
    cut, alt = decrypt_cut(ROLE, key, jewel)
    return path_finding("DARB-PATH-001", API, jewel,
                        [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {jewel}"],
                        810, "critical", cut, alt, defaults=IRSA_DEFAULTS, **pii_decrypt_fixes(cut, alt))


for n, jewel, key, other in (
        ("19_secrets_manager", SECRET, SECRET_KEY, "the decrypt is conditioned on another secret's SecretARN encryption context"),
        ("20_ssm_securestring", PARAM, PARAM_KEY, "the decrypt is conditioned on another parameter's PARAMETER_ARN encryption context")):
    E[f"{n}/vulnerable"] = {"derived_from": "Phase 6 instruction: " + n.split("_", 1)[1].replace("_", " ") + " as a target",
                            "findings": [secret_target(jewel, key), broad_grant(ROLE), no_default_deny(NS_PAYMENTS)]}
    E[f"{n}/fixed"] = {"derived_from": "Phase 6 instruction, fixed: " + other,
                       "findings": [no_default_deny(NS_PAYMENTS)],
                       "absent": [{"rule": "DARB-PATH-001", "jewel": jewel}, {"rule": "DARB-POST-008", "resource": ROLE}]}

# Item 41: the secret's resource policy follows item 40's rule. A role in
# the secret's account that may secretsmanager:PutResourcePolicy on it has
# the rewrite as an edge, whether or not it already reads the secret, and
# a cut of the direct read counts only with a cut of the rewrite.
# rewrite_beside_read: payments-api also has PutResourcePolicy on the
# secret (its own statement, RewriteSecret). The cut stays the decrypt
# (narrow, identity, 1): the rewritten read needs the same decrypt (the
# same statement on "*": one change). The alternative, sharing no edge
# with it, must break both reads: the direct read (revoke, 3) and the
# rewrite (PutResourcePolicy, revoke, 4) = 7, which ties with the IRSA
# trust (its :sub pinned exactly: revoke, trust, 7), closer to the entry:
# the trust. (Before, a guard refused the read's identity fix and left
# the read the alternative at 3, which the rewrite would undo.)
SECRET_TRUST = f"ASSUMES {SA_API} -> {ROLE}"
cut19, alt19 = decrypt_cut(ROLE, SECRET_KEY, SECRET)
E["19_secrets_manager/rewrite_beside_read"] = {
    "derived_from": "item 41: PutResourcePolicy on the secret beside the direct read", "findings": [
        path_finding("DARB-PATH-001", API, SECRET, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {SECRET}"],
                     810, "critical", cut19, [SECRET_TRUST], defaults=IRSA_DEFAULTS,
                     fix=[step(cut19[0], "identity", "narrow", 1)], other_side=[step(cut19[0], "resource", "narrow", 2)],
                     alternative_detail=[step(SECRET_TRUST, "trust", "revoke", 7)]),
        broad_grant(ROLE), no_default_deny(NS_PAYMENTS)]}
# rewrite_only: payments-api may PutResourcePolicy on the secret and
# decrypt with kms:Decrypt on "*", but not GetSecretValue. Before item 41
# no rewrite was built for a secret: no path at all. Now
# CAN_ESCALATE[rewrite-resource-policy] payments-api -> "payments-api with
# the secret's policy granting it" (identity: the role's ARN), which reads
# it through the rewritten policy (same account: the resource policy
# alone grants) and decrypts with its own kms:Decrypt: DARB-PATH-002,
# RUNS_AS, ASSUMES, CAN_ESCALATE, CAN_READ_PLAINTEXT: 4 edges (729);
# exposure 1000 (public LoadBalancer): 729; secret 1000: 729, critical. Cut:
# the decrypt (narrow, identity, 1; the default key policy: narrow,
# resource, 2); the alternative: the rewritten read, cut where
# PutResourcePolicy is granted (explicit: revoke, identity, 4) < the trust
# (7). DARB-POST-008 on the role (kms:Decrypt on "*"): 600.
E["19_secrets_manager/rewrite_only"] = {
    "derived_from": "item 41: PutResourcePolicy on the secret without GetSecretValue", "findings": [
        path_finding("DARB-PATH-002", API, SECRET, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_ESCALATE {ROLE}", f"CAN_READ_PLAINTEXT {SECRET}"],
                     729, "critical", cut19, alt19, defaults=IRSA_DEFAULTS,
                     fix=[step(cut19[0], "identity", "narrow", 1)], other_side=[step(cut19[0], "resource", "narrow", 2)],
                     alternative_detail=[step(alt19[0], "identity", "revoke", 4)]),
        broad_grant(ROLE), no_default_deny(NS_PAYMENTS)]}

# 20 rewrite_only (item 41): the same for an SSM parameter, whose resource
# policy (ssm:PutResourcePolicy; read by ssm:GetResourcePolicies) the role
# may rewrite, without any ssm:GetParameter*: DARB-PATH-002 through the
# rewrite, 729, critical; the same cut (the decrypt, 1; key policy, 2) and
# alternative (the rewritten read, revoke, 4).
cut20, alt20 = decrypt_cut(ROLE, PARAM_KEY, PARAM)
E["20_ssm_securestring/rewrite_only"] = {
    "derived_from": "item 41: ssm:PutResourcePolicy on the parameter without GetParameter", "findings": [
        path_finding("DARB-PATH-002", API, PARAM, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_ESCALATE {ROLE}", f"CAN_READ_PLAINTEXT {PARAM}"],
                     729, "critical", cut20, alt20, defaults=IRSA_DEFAULTS,
                     fix=[step(cut20[0], "identity", "narrow", 1)], other_side=[step(cut20[0], "resource", "narrow", 2)],
                     alternative_detail=[step(alt20[0], "identity", "revoke", 4)]),
        broad_grant(ROLE), no_default_deny(NS_PAYMENTS)]}

# 21 - Kubernetes Secret. ci-runner (not exposed: 400) runs as ci, whose
# Role may get secrets in payments; its token is mounted by default. The
# path is its own Kubernetes token (RUNS_AS[k8s-token], DESIGN.md 7.2:
# direct access, Phase 6 review), then the RBAC read of
# payments/db-credentials (DataClass secret, 1000): DARB-PATH-001. 2 edges (900): 400 x 900 = 360; x 1000 = 360, medium.
# The cut is turning the token mount off: ci's Role binding is used on the
# path, so it takes away a right granted on purpose: workload, revoke, 5
# (Phase 6 review, round 6; it was narrow, 3). The RBAC read also costs 5
# (rbac, revoke): equal, closest to the entry: the token; the read is the
# alternative. DARB-POST-004 on ci-runner (token mounted by default, the
# account has RBAC): 350, medium. Fixed: the pod sets
# automountServiceAccountToken: false: no path, no DARB-POST-004.
K8S_SECRET = f"k8s:{PROD}/payments/Secret/db-credentials"
TOKEN_EDGE = f"RUNS_AS[k8s-token] {CI} -> {SA_CI}"
K8S_READ = f"CAN_READ_PLAINTEXT {SA_CI} -> {K8S_SECRET}"
E["21_k8s_secret/vulnerable"] = {"derived_from": "Phase 6 instruction: Kubernetes Secrets as targets", "findings": [
    path_finding("DARB-PATH-001", CI, K8S_SECRET, [f"RUNS_AS[k8s-token] {SA_CI}", f"CAN_READ_PLAINTEXT {K8S_SECRET}"],
                 360, "medium", [TOKEN_EDGE], [K8S_READ], defaults=[AUTOMOUNT_DEFAULT],
                 fix=[step(TOKEN_EDGE, "workload", "revoke", 5)],
                 # The cut edge (a fact) has no other side. Round 5: the only
                 # other edge is the RBAC read itself: rbac, revoke, 5.
                 other_side=[], alternative_detail=[step(K8S_READ, "rbac", "revoke", 5)]),
    posture("DARB-POST-004", CI, 350, "medium", [AUTOMOUNT_DEFAULT]),
    no_default_deny(NS_PAYMENTS)]}
E["21_k8s_secret/fixed"] = {"derived_from": "Phase 6 instruction, fixed: automountServiceAccountToken: false",
                            "findings": [no_default_deny(NS_PAYMENTS)],
                            "absent": [{"rule": "DARB-PATH-001", "jewel": K8S_SECRET}, {"rule": "DARB-POST-004", "resource": CI}]}

# 23 - Kubernetes Secrets read without RBAC (DESIGN.md 12.1, priority 1;
# Phase 7). The kubelet gives a pod every Secret its spec names (a volume,
# env valueFrom.secretKeyRef, envFrom.secretRef), with no RBAC check on
# the pod's identity (Kubernetes docs, Secrets, sections "Using Secrets as
# files from a Pod" and "Using Secrets as environment variables"); and
# whoever may create pods in a namespace can create one that mounts any
# Secret of it (Kubernetes docs, RBAC Good Practices, section "Workload
# creation": permission to create workloads in a namespace implicitly
# grants access to the Secrets that can be mounted in its pods).
# Vulnerable: api (not exposed: 400) names payments/db-credentials
# (DataClass secret, 1000) in an env var and a volume; its token is not
# mounted, it has no RBAC. One edge, CAN_READ_PLAINTEXT[mount]: 400 x 1000
# (1 edge) = 400; x 1000 = 400, medium. The only fix is the workload's:
# stop naming the Secret, revoke (it removes what the pod was written to
# use), 5. No other side, no alternative (one edge).
# ci-runner (400) runs as ci, token mounted by default, whose Role may
# create pods in payments: RUNS_AS[k8s-token], then
# CAN_READ_PLAINTEXT[pod-create] (an RBAC right, like the [k8s] read of
# scenario 21). 2 edges: 360, medium. Cut as in scenario 21: the token
# mount (workload, revoke, 5, the path uses ci's RBAC) and the Role grant
# (rbac, revoke, 5) are equal: closest to the entry, the token; the grant
# is the alternative. ci may also create pods running as api
# (CAN_ESCALATE[rbac] ci -> api), but nothing leads from api's account to
# the Secret (the mount edge starts at the api workload): no escalation
# finding. DARB-POST-004 on ci-runner (350, medium, the default), and
# DARB-POST-007 on payments. Fixed: api names only api-config (no
# DataClass: not a jewel), ci's Role is get/list pods: no path;
# DARB-POST-004 stays (ci still has RBAC, token mounted by default).
API_W = f"k8s:{PROD}/payments/Deployment/api"
DB_SECRET = f"k8s:{PROD}/payments/Secret/db-credentials"
MOUNT_EDGE = f"CAN_READ_PLAINTEXT[mount] {API_W} -> {DB_SECRET}"
POD_CREATE_EDGE = f"CAN_READ_PLAINTEXT[pod-create] {SA_CI} -> {DB_SECRET}"
E["23_k8s_secret_mount/vulnerable"] = {"derived_from": "DESIGN.md 12.1 priority 1: Secrets mounted into pods, and through pod creation", "findings": [
    path_finding("DARB-PATH-001", API_W, DB_SECRET, [f"CAN_READ_PLAINTEXT[mount] {DB_SECRET}"],
                 400, "medium", [MOUNT_EDGE], [], fix=[step(MOUNT_EDGE, "workload", "revoke", 5)],
                 other_side=[], alternative_detail=[]),
    path_finding("DARB-PATH-001", CI, DB_SECRET, [f"RUNS_AS[k8s-token] {SA_CI}", f"CAN_READ_PLAINTEXT[pod-create] {DB_SECRET}"],
                 360, "medium", [TOKEN_EDGE], [POD_CREATE_EDGE], defaults=[AUTOMOUNT_DEFAULT],
                 fix=[step(TOKEN_EDGE, "workload", "revoke", 5)],
                 other_side=[], alternative_detail=[step(POD_CREATE_EDGE, "rbac", "revoke", 5)]),
    posture("DARB-POST-004", CI, 350, "medium", [AUTOMOUNT_DEFAULT]),
    no_default_deny(NS_PAYMENTS)]}
# Fixed, with unclassified stores: api-config has no classification, so it
# is a jewel of classification unclassified. api (not exposed: 400) names
# it: one edge, CAN_READ_PLAINTEXT[mount]: likelihood 400; impact 400 x
# blast radius 1000 = 400; 400 x 400 = 160, low. Cut as in the vulnerable
# variant: stop naming it, workload, revoke, 5; one edge, no alternative.
# ci's Role may only get and list pods: it reaches neither Secret.
API_CONFIG = f"k8s:{PROD}/payments/Secret/api-config"
CONFIG_MOUNT = f"CAN_READ_PLAINTEXT[mount] {API_W} -> {API_CONFIG}"
E["23_k8s_secret_mount/fixed"] = {"derived_from": "DESIGN.md 12.1 priority 1, fixed: no classified jewel named, no pod creation",
                                  "findings": [
                                      path_finding("DARB-PATH-001", API_W, API_CONFIG, [f"CAN_READ_PLAINTEXT[mount] {API_CONFIG}"],
                                                   160, "low", [CONFIG_MOUNT], [], fix=[step(CONFIG_MOUNT, "workload", "revoke", 5)],
                                                   other_side=[], alternative_detail=[]),
                                      posture("DARB-POST-004", CI, 350, "medium", [AUTOMOUNT_DEFAULT]), no_default_deny(NS_PAYMENTS)],
                                  "absent": [{"rule": "DARB-PATH-001", "jewel": DB_SECRET}],
                                  "notes": [unclassified_note(API_CONFIG)]}

# 24 - an untagged bucket (added after v0.1.0-rc.1). records/exporter (no
# Service: not exposed, 400) runs as records/exporter, whose IRSA role
# records-exporter (trust: :sub and :aud exact) has s3:GetObject on
# "arn:aws:s3:::patient-records-vault/*". The bucket has no tags, no
# policy and no encryption configuration (SSE-S3 by documented default):
# unclassified. Its public access block turns everything off: with no
# bucket policy nothing grants public access (ACLs are not modelled yet, a
# note), so it adds no edge. RUNS_AS, ASSUMES,
# CAN_READ_PLAINTEXT: 3 edges (810): 400 x 810 = 324; impact 400 x blast
# radius 1000 = 400; 324 x 400 = 129 (rounded down), low. Cut: the read,
# explicit: revoke, identity, 3; no bucket policy, no key: no other side.
# Alternative: the IRSA trust, :sub exact: revoke, trust, 7 (RUNS_AS is
# never offered). Posture rules do not apply to an unclassified bucket:
# no DARB-POST-005, although restrict_public_buckets is false (it would
# fire on a classified bucket); DARB-POST-007 on records. The coverage note names the bucket.
# fixed: the exporter only writes to the vault (s3:PutObject): no read, no
# path; the bucket is still unclassified, so the note stays.
# ignore: the vulnerable input with crown_jewels.unclassified: ignore in
# darb.yaml: the bucket is no jewel, no path, and the note says the
# store was not scanned.
VAULT = "arn:aws:s3:::patient-records-vault"
EXPORTER = f"k8s:{PROD}/records/Deployment/exporter"
SA_EXPORTER = f"k8s:{PROD}/records/ServiceAccount/exporter"
EXPORTER_ROLE = f"arn:aws:iam::{ACCT}:role/records-exporter"
NS_RECORDS = f"k8s:{PROD}//Namespace/records"
VAULT_READ = f"CAN_READ {EXPORTER_ROLE} -> {VAULT}"
EXPORTER_TRUST = f"ASSUMES {SA_EXPORTER} -> {EXPORTER_ROLE}"
E["24_unclassified_bucket/vulnerable"] = {"derived_from": "after v0.1.0-rc.1: a data store without classification is a crown jewel, unclassified", "findings": [
    path_finding("DARB-PATH-001", EXPORTER, VAULT,
                 [f"RUNS_AS {SA_EXPORTER}", f"ASSUMES {EXPORTER_ROLE}", f"CAN_READ_PLAINTEXT {VAULT}"],
                 129, "low", [VAULT_READ], [EXPORTER_TRUST], defaults=IRSA_DEFAULTS + [S3_DEFAULT],
                 fix=[step(VAULT_READ, "identity", "revoke", 3)], other_side=[],
                 alternative_detail=[step(EXPORTER_TRUST, "trust", "revoke", 7)]),
    no_default_deny(NS_RECORDS)],
    "absent": [{"rule": "DARB-POST-005", "resource": VAULT}],
    "notes": [unclassified_note(VAULT)]}
E["24_unclassified_bucket/fixed"] = {"derived_from": "after v0.1.0-rc.1, fixed: the exporter only writes to the bucket",
                                     "findings": [no_default_deny(NS_RECORDS)],
                                     "absent": [{"rule": "DARB-PATH-001", "jewel": VAULT}],
                                     "notes": [unclassified_note(VAULT)]}
E["24_unclassified_bucket/ignore"] = {"derived_from": "after v0.1.0-rc.1: the vulnerable input with crown_jewels.unclassified: ignore",
                                      "findings": [no_default_deny(NS_RECORDS)],
                                      "absent": [{"rule": "DARB-PATH-001", "jewel": VAULT}],
                                      "notes": [ignored_note(VAULT)]}

# Phase 6 review, item 2 - 01_classic/key_outside_input: scenario 1 with the
# PII bucket encrypted by a key that is not in the input (aws_kms_key.pii
# removed; kms_master_key_id is a literal key ARN). The key's policy is
# unknown, so CAN_DECRYPT needs an unknown allow (KMS requires the key
# policy to allow): unconfirmed, confidence low, a coverage gap names the
# key. Worst case: 729, critical, as scenario 1. Cut: the decrypt has no
# side (DESIGN.md 9.1, SCORING.md 4.1-4.2): without the identity policies
# the unknown key policy may still allow, and the unknown key policy may
# let the role rewrite it (kms:PutKeyPolicy), so neither side counts. The
# Round 7: the key policy side rests only on the unknown key policy (the
# guard that it may let the role rewrite it is decided by the same
# resolution): resolve, 0, by scanning the key (its Terraform or plan, or a
# snapshot of its account). The cut is that resolve step; nothing is
# uncuttable any more; the alternative is the read, explicit: revoke,
# identity, 3.
# DARB-POST-008 on the role (kms:Decrypt on "*").
OUTSIDE_KEY = f"arn:aws:kms:us-east-1:{ACCT}:key/0b1c2d3e-0000-4000-8000-000000000001"
KEY_SCAN = "scan the key's Terraform or plan, or a snapshot of its account"
E["01_classic/key_outside_input"] = {"derived_from": "Phase 6 review, item 2: a KMS key outside the input", "findings": [
    path_finding("DARB-PATH-001", API, PII, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                 729, "critical", [f"CAN_DECRYPT[for {PII}] {ROLE} -> {OUTSIDE_KEY}"], [f"CAN_READ {ROLE} -> {PII}"],
                 confirmed=False, confidence="low", defaults=IRSA_DEFAULTS, undecided=[OUTSIDE_KEY + " is not in the input"],
                 fix=[step(f"CAN_DECRYPT[for {PII}] {ROLE} -> {OUTSIDE_KEY}", "resource", "resolve", 0, resolve=KEY_SCAN)],
                 other_side=[], alternative_detail=[step(f"CAN_READ {ROLE} -> {PII}", "identity", "revoke", 3)]),
    broad_grant(ROLE), no_default_deny(NS_PAYMENTS)]}

# Phase 6 review, item 1 - 19_secrets_manager/unknown_managed_policy:
# scenario 19 with an AWS managed policy attached to payments-api that is
# not in the vendored snapshot (NOT_IN_SNAPSHOT), so its document is an
# unknown Allow and an unknown Deny. The read and the decrypt are still
# granted by the role's inline policy and the key policy: their only
# unknown is a possible Deny: confirmed_unless_denied, confidence medium.
# The score is the worst case, no unknown Deny applying: 810, critical (it
# was 324 when confidence was a factor). Cut: under the worst case the
# unknown policy may let the role rewrite its own grants (iam:PutRolePolicy),
# the key policy (kms:PutKeyPolicy) and the secret's resource policy
# (secretsmanager:PutResourcePolicy): the key policy side is lost
# (SCORING.md 4.2). Rounds 5-6: the role's own edges keep their identity
# side. The policy is not in the snapshot: its share of any grant is
# an unknown Allow, so it is resolved (0, tools/refresh-managed-policies),
# never detached (round 7). The decrypt's identity side is the inline
# kms:Decrypt on "*" (broad, narrow, 1) plus the policy (resolve, 0);
# the read's is the inline GetSecretValue on the exact ARN (revoke, 3) plus
# the resolve; CAN_ESCALATE[iam:modify-policy] to "role with any
# permission" rests on that policy alone (resolve, 0). Cuts:
# {decrypt, escalate} = 1 + 0 = 1; {read, escalate} = 3; the IRSA trust
# (:sub exact, revoke) 7. The cut is the first, pending resolution; the
# alternative sharing no edge with it is the trust ({read, escalate} shares
# the escalation).
TRUST_EDGE = f"ASSUMES {SA_API} -> {ROLE}"
UNKNOWN_DECRYPT = f"CAN_DECRYPT[for {SECRET}] {ROLE} -> {SECRET_KEY}"
UNKNOWN_ESCALATE = f"CAN_ESCALATE[iam:modify-policy] {ROLE} -> {ROLE}"
E["19_secrets_manager/unknown_managed_policy"] = {
    "derived_from": "Phase 6 review, item 1: an unknown AWS managed policy never lowers the severity", "findings": [
        path_finding("DARB-PATH-001", API, SECRET, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {SECRET}"],
                     810, "critical", [UNKNOWN_DECRYPT, UNKNOWN_ESCALATE], [TRUST_EDGE], confirmed=False,
                     status="confirmed_unless_denied", confidence="medium",
                     defaults=IRSA_DEFAULTS, undecided=["DarbExampleNotInSnapshot", "tools/refresh-managed-policies"],
                     # Item 41: narrowing the inline kms:Decrypt holds only
                     # together with removing the (unknown) key policy rewrite.
                     fix=[step(UNKNOWN_DECRYPT, "identity", "narrow", 1, requires=[
                              {"remove": ["kms:PutKeyPolicy", "kms:CreateGrant"], "from": ROLE, "on": SECRET_KEY, "unknown": True}]),
                          # Item 43 (approved): one resolve, one step for
                          # both edges it decides.
                          step(UNKNOWN_DECRYPT, "identity", "resolve", 0, NOT_IN_SNAPSHOT, "tools/refresh-managed-policies",
                               edges=[UNKNOWN_DECRYPT, UNKNOWN_ESCALATE])],
                     # Item 41 (approved): the rewrite of the key policy is an
                     # edge now (the unknown policy may grant kms:PutKeyPolicy
                     # and kms:CreateGrant), so the key policy's side is no
                     # longer lost: the direct decrypt's (narrow, 2) holds only
                     # together with removing that rewrite, which is unknown
                     # (requires); the rewritten decrypt's, which removes it,
                     # names the Put*s in its policy.
                     # Item 45 (approved): both other sides narrow the
                     # same key policy statement for the same role (its
                     # kms:Decrypt, and the kms:PutKeyPolicy and
                     # kms:CreateGrant of its rewrite): one change, one
                     # step at 2. The change removes the rewrite itself, so
                     # no requirement is shown. The label says what the
                     # patch does: an explicit Deny, the statement (kms:*)
                     # left as it is.
                     other_side=[step(UNKNOWN_DECRYPT, "resource", "narrow", 2,
                                      f"{SECRET_KEY}#key-policy Enable IAM User Permissions: stop granting kms:CreateGrant, "
                                      f"kms:Decrypt, kms:PutKeyPolicy to {ROLE} (an explicit Deny; the statement is not edited); "
                                      "everything else kms:* grants stays (except kms:CreateGrant, kms:Decrypt, kms:PutKeyPolicy to those)")],
                     alternative_detail=[step(TRUST_EDGE, "trust", "revoke", 7)]),
        # Phase 6 review, dominance (DESIGN.md 8): the unknown policy may let
        # payments-api rewrite its own policies (an unconfirmed escalation),
        # but payments-api reads the secret directly at a stronger status
        # (confirmed_unless_denied): dominated, no DARB-PATH-002.
        broad_grant(ROLE), no_default_deny(NS_PAYMENTS)]}

# 22 - one pair, two findings (Phase 6 review). apps/app (not exposed: 400)
# assumes role/app by IRSA. role/app reads the PII bucket (s3:GetObject on
# its objects, explicit) and decrypts its key under a condition on
# kms:EncryptionContext:aws:s3:arn whose value is var.pii_bucket_arn, a
# variable with no value: statically unresolved, so the decrypt needs an
# unknown allow. role/app may also sts:AssumeRole role/ops (whose trust names
# role/app); role/ops reads nothing but may iam:PutRolePolicy on itself, so
# it grants itself the read and the decrypt (role with any permission):
# confirmed.
#
# DARB-PATH-001 (the paths without an escalation): RUNS_AS, ASSUMES app,
# CAN_READ_PLAINTEXT: 3 edges (810): 400 x 810 = 324; x 900 = 291, medium;
# unconfirmed, confidence low; undecided names the variable and --plan. Cut
# (SCORING.md 4.1): the decrypt's identity grant rests only on its context
# condition, whose value is unresolved: resolve, 0, -var-file setting
# pii_bucket_arn (Phase 6 review, round 7; it was narrow, 1); the key policy
# is the default (the account root): narrow, resource, 2;
# the alternative is the explicit read: revoke, identity, 3. role/app can
# regain the access only through role/ops, another identity, so the cut
# holds (SCORING.md 4.2).
#
# DARB-PATH-002: RUNS_AS, ASSUMES app, ASSUMES ops, CAN_ESCALATE ops,
# CAN_READ_PLAINTEXT: 5 edges (656): 400 x 656 = 262; x 900 = 235, low;
# confirmed. Not dominated: role/ops has no access of its own. Nothing
# after the "any permission" node is cuttable (SCORING.md 4.2), but the edge
# into it is: CAN_ESCALATE ops -> ops is role/ops's own iam:PutRolePolicy on
# its ARN, explicit: revoke, identity, 4 (SCORING.md 4.1, IAM escalation);
# an IAM role has no resource policy for that action: no other side.
# ASSUMES app -> ops has one side only: role/ops's trust names role/app's
# ARN in the same account, and a same-account resource policy naming an IAM
# role ARN grants on its own (DESIGN.md 6, the "Same-account effect" table;
# IAM User Guide): without role/app's identity policies the assume is still
# allowed, so that side does not count (SCORING.md 4.1); the trust names
# role/app exactly: revoke, trust, 7. (Corrected at the Phase 6 review: the
# first derivation gave it an identity side, revoke, 3; the engine was
# right, open_mismatches group I.) The min-cut is the root cause itself:
# CAN_ESCALATE ops, revoke, identity, 4. The cheapest cut sharing no edge
# with it: the IRSA trust (7) or the ASSUMES trust (7), equal; closest to
# the entry: the IRSA trust. Neither cut breaks the other finding's path:
# also_fixes empty.
#
# DARB-POST-006 on the key (rotation by the Terraform default) and
# DARB-POST-007 on apps. The unresolved variable is a coverage gap: exit 3
# (no finding at or above high).
APP_ROLE = f"arn:aws:iam::{ACCT}:role/app"
OPS_ROLE = f"arn:aws:iam::{ACCT}:role/ops"
APP = f"k8s:{PROD}/apps/Deployment/app"
SA_APP = f"k8s:{PROD}/apps/ServiceAccount/app"
NS_APPS_22 = f"k8s:{PROD}//Namespace/apps"


def app_direct(confirmed):
    path = [f"RUNS_AS {SA_APP}", f"ASSUMES {APP_ROLE}", f"CAN_READ_PLAINTEXT {PII}"]
    if not confirmed:
        cut, alt = decrypt_cut(APP_ROLE, PII_KEY, PII)
        return path_finding("DARB-PATH-001", APP, PII, path, 291, "medium", cut, alt,
                            confirmed=False, confidence="low", defaults=IRSA_DEFAULTS, undecided=["pii_bucket_arn", "--plan"],
                            **{**pii_decrypt_fixes(cut, alt),
                               "fix": [step(cut[0], "identity", "resolve", 0, resolve="-var-file (pii_bucket_arn)")]})
    # Dominance variant (Phase 6 review, round 4). role/app reads the
    # bucket, decrypts with no condition (confirmed) and may iam:PutRolePolicy
    # on itself. Its escalation path (RUNS_AS, ASSUMES app, CAN_ESCALATE app,
    # CAN_READ_PLAINTEXT, confirmed) is dominated and hidden, but it stays in
    # this finding's cut (DESIGN.md 8): the cut must break both paths.
    # Capacities (SCORING.md 4.1):
    #   RUNS_AS 100; ASSUMES sa -> app, the IRSA trust names apps:app
    #   exactly: revoke, trust, 7 (role/app's side: none, IRSA);
    #   CAN_DECRYPT[for PII] app -> key: kms:Decrypt on the key ARN, no
    #   encryption-context condition, broad: narrow, identity, 1 (the
    #   default key policy, account root: narrow, resource, 2);
    #   CAN_READ app -> PII: s3:GetObject on the bucket's objects, explicit:
    #   revoke, identity, 3 (no bucket policy: no other side);
    #   CAN_ESCALATE app -> app: iam:PutRolePolicy on role/app's own ARN,
    #   explicit: revoke, identity, 4 (no other side);
    #   after the "any permission" node: uncuttable.
    # Cuts breaking both paths: {decrypt 1, escalate 4} = 5;
    # {read 3, escalate 4} = 7; {trust} = 7; {RUNS_AS} = 100. The min-cut is
    # 5. Cutting the decrypt alone (1) is not a cut: the escalation path
    # survives and becomes a DARB-PATH-002 (TestDominatedPathsStayInTheCut).
    # alternative_fix, the cheapest cut sharing no edge with it: the IRSA
    # trust, 7 (the {read, escalate} cut shares the escalation). Both
    # identity fixes are statements of role/app's one inline policy
    # (data-access): shared_fix_possible names role/app.
    decrypt = f"CAN_DECRYPT[for {PII}] {APP_ROLE} -> {PII_KEY}"
    escalate = f"CAN_ESCALATE[iam:modify-policy] {APP_ROLE} -> {APP_ROLE}"
    trust = f"ASSUMES {SA_APP} -> {APP_ROLE}"
    return path_finding("DARB-PATH-001", APP, PII, path, 291, "medium", [decrypt, escalate], [trust], defaults=IRSA_DEFAULTS,
                        fix=[step(decrypt, "identity", "narrow", 1), step(escalate, "identity", "revoke", 4)],
                        other_side=[step(decrypt, "resource", "narrow", 2)],
                        alternative_detail=[step(trust, "trust", "revoke", 7)], shared_fix=[APP_ROLE])


OPS_EDGE = f"ASSUMES {APP_ROLE} -> {OPS_ROLE}"
OPS_ESCALATE = f"CAN_ESCALATE[iam:modify-policy] {OPS_ROLE} -> {OPS_ROLE}"
# Item 26: exit 1, no longer 3: the floored PATH-002 is high, at --fail-on
# (findings at or above it outrank incomplete coverage, DESIGN.md 11).
# (Corrected after the first run: the draft kept exit 3.)
E["22_direct_and_escalation/vulnerable"] = {
    "derived_from": "Phase 6 review: a pair with a direct finding and an escalation finding", "exit_code": 1,
    "distinct_fingerprints": True, "findings": [
        app_direct(False),
        # Item 26: CAN_ESCALATE into role/ops with any permission (no
        # boundary): an administrator: 235 -> 450, high.
        floored(path_finding("DARB-PATH-002", APP, PII,
                             [f"RUNS_AS {SA_APP}", f"ASSUMES {APP_ROLE}", f"ASSUMES {OPS_ROLE}", f"CAN_ESCALATE {OPS_ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                             235, "low", [OPS_ESCALATE], [f"ASSUMES {SA_APP} -> {APP_ROLE}"], defaults=IRSA_DEFAULTS,
                             fix=[step(OPS_ESCALATE, "identity", "revoke", 4)], other_side=[],
                             alternative_detail=[step(f"ASSUMES {SA_APP} -> {APP_ROLE}", "trust", "revoke", 7)])),
        rotation_off(PII_KEY), no_default_deny(NS_APPS_22)]}
E["22_direct_and_escalation/fixed"] = {
    "derived_from": "Phase 6 review, fixed: role/ops can no longer rewrite its own policy", "exit_code": 3, "findings": [
        app_direct(False), rotation_off(PII_KEY), no_default_deny(NS_APPS_22)],
    "absent": [{"rule": "DARB-PATH-002", "entry": APP, "jewel": PII}]}
E["22_direct_and_escalation/dominance"] = {
    "derived_from": "Phase 6 review, dominance: role/app decrypts (confirmed) and rewrites its own policy; no role/ops",
    "exit_code": 0, "findings": [app_direct(True), rotation_off(PII_KEY), no_default_deny(NS_APPS_22)],
    "absent": [{"rule": "DARB-PATH-002", "entry": APP, "jewel": PII}]}

# Remediation strategies (Phase 5 review). A root-cause fix narrows the
# broad Allow to what declared intended access uses through it; without
# intended access it is an unverified suggestion, the mitigation (a Deny for
# this path only) comes first, with the advice to declare intended access.
NOTE_INTENDED = "declare intended_access to get a verified root-cause fix"
MITIGATION_FIRST = {"order": ["mitigation", "root-cause"], "verified": [True, False], "note": NOTE_INTENDED}


def with_remediation(variant, rule, jewel, remediation):
    for f in E[variant]["findings"]:
        if f["rule"] == rule and f.get("jewel") == jewel:
            f["remediation"] = remediation
            return
    raise KeyError(variant)


# 1 and 6: kms:Decrypt / sts:AssumeRole on "*", no intended access declared.
with_remediation("01_classic/vulnerable", "DARB-PATH-001", PII, MITIGATION_FIRST)
with_remediation("06_role_chain_cross_account/vulnerable", "DARB-PATH-001", WAREHOUSE, MITIGATION_FIRST)
# 10: UNKNOWN until the organization ID is known: what is missing, no fix.
with_remediation("10_kms_principal_org_id/vulnerable", "DARB-PATH-001", PII, {"missing": True})

# 1b - scenario 1 plus the API's legitimate use, declared: it reads the
# payment receipts bucket (its own KMS key). The PII path is scenario 1's
# (729, critical; cut: the broad decrypt, identity, narrow, 1). The intended
# path decrypts the receipts key through DecryptAnything, so the root cause
# narrows its Resource from "*" to exactly that key: it removes the PII
# decrypt and keeps the intended read; verified, it comes first, then the
# mitigation (also verified). The receipts key has no rotation (as in 1
# fixed). The fixed variant is that root-cause fix applied.
E["01b_classic_intended/vulnerable"] = {"derived_from": "Phase 5 review: scenario 1 with intended_access declared",
    "findings": [classic(), rotation_off(RECEIPTS_KEY), no_default_deny(NS_PAYMENTS), broad_grant(ROLE)],
    # api reads the unclassified receipts bucket as declared: not reported.
    "absent": [{"rule": "DARB-PATH-001", "jewel": RECEIPTS}],
    "intended_access": intended("verified"), "notes": [unclassified_note(RECEIPTS)]}
with_remediation("01b_classic_intended/vulnerable", "DARB-PATH-001", PII, {"order": ["root-cause", "mitigation"], "verified": [True, True]})
E["01b_classic_intended/fixed"] = {"derived_from": "Phase 5 review: the root-cause fix of 1b applied (kms:Decrypt on the receipts key only)",
    "findings": [rotation_off(RECEIPTS_KEY), no_default_deny(NS_PAYMENTS)],
    "absent": ABSENT_PII + [{"rule": "DARB-PATH-001", "jewel": RECEIPTS}],
    "intended_access": intended("verified"), "notes": [unclassified_note(RECEIPTS)]}


# Phase 2 of the limits (after v0.1.0-rc.1): KMS grants and S3 ACLs,
# derived by hand before the engine changed. Sources:
# - KMS Developer Guide, Grants in AWS KMS: grants are "considered along
#   with key policies and IAM policies", "can allow access to a KMS key, but
#   not deny access"; Determining access: grants are "an alternative to the
#   key policy"; Controlling access: no principal has access "unless that
#   permission is provided explicitly and never denied". Decided after
#   v0.1.0-rc.1: a grant is a resource-side Allow of its operations to its
#   grantee; in the key's account it allows alone, and explicit Denies still
#   apply.
# - KMS API Reference, GrantConstraints: EncryptionContextEquals is "an
#   exact, case-sensitive match", EncryptionContextSubset lets the request
#   "also have additional encryption context pairs"; not both at once.
# - A grant cannot be edited (the API has no UpdateGrant): its only fix is
#   to revoke or retire it, or delete the aws_kms_grant, so its side is a
#   revoke whatever it names (resource side, 4; SCORING.md 4.1).
# - S3 User Guide, Access control list (ACL) overview: a bucket ACL's READ
#   "Allows grantee to list the objects in the bucket" (s3:ListBucket); an
#   object's READ "Allows grantee to read the object data" (s3:GetObject).
#   Decided after v0.1.0-rc.1: a bucket ACL is never a read of the data;
#   with ACLs enabled, object ACLs (read per object only) are not collected:
#   one gap per bucket, and the S3 ACLs note names it.
# - S3 User Guide, Object Ownership: BucketOwnerEnforced: "ACLs are
#   disabled ... ACLs no longer affect permissions to data". AWS What's New
#   (2022-12-13): from April 2023 S3 disables ACLs for all new buckets
#   "regardless of how they are created". A bucket the plan creates: ACLs
#   disabled (documented default); any other Terraform bucket without
#   aws_s3_bucket_ownership_controls: unknown, one gap.
# - Terraform: KMS grants created at runtime by AWS services are not in the
#   configuration: one note for the scan, naming its keys.
KMS_RUNTIME = "created at runtime by AWS services are not visible in IaC"
OWNERSHIP_UNKNOWN = "Object Ownership of this bucket is not in the input"


def kms_runtime_note(*keys):
    return {"subject": "KMS grants", "contains": [KMS_RUNTIME, *keys]}


# 25 - the PII key's policy names only role/key-admin (no account-root
# statement, so IAM policies cannot let anyone use the key); payments-api
# has s3:GetObject on the PII objects and no kms permission; aws_kms_grant
# gives payments-api Decrypt with no constraint. Scenario 1's shape: api
# public (1000), RUNS_AS, ASSUMES, CAN_READ_PLAINTEXT, 3 edges (810);
# confirmed (the grant allows in the key's own account); impact pii 900 x
# 1000: 729, critical. Cut: the decrypt has no identity side (without
# payments-api's identity policies the grant still allows), and its
# resource side is the grant: revoke, 4. The read is explicit: revoke,
# identity, 3; the bucket has no policy. The derived read is cut at the
# read (3 < 4); the alternative sharing no edge is the decrypt (the grant,
# 4), cheaper than the IRSA trust (7). DARB-POST-007 on payments; rotation
# is on. Ownership BucketOwnerEnforced and Block Public Access are stated:
# no gap. The scan has Terraform keys: the runtime grants note.
GRANT_DECRYPT = f"CAN_DECRYPT[for {PII}] {ROLE} -> {PII_KEY}"
GRANT_READ = f"CAN_READ {ROLE} -> {PII}"
E["25_kms_grant/vulnerable"] = {"derived_from": "phase 2: a KMS grant the key policy does not show", "exit_code": 1, "findings": [
    path_finding("DARB-PATH-001", API, PII, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                 729, "critical", [GRANT_READ], [GRANT_DECRYPT], defaults=IRSA_DEFAULTS,
                 fix=[step(GRANT_READ, "identity", "revoke", 3)], other_side=[],
                 alternative_detail=[step(GRANT_DECRYPT, "resource", "revoke", 4)]),
    no_default_deny(NS_PAYMENTS)],
    "notes": [kms_runtime_note(PII_KEY)], "gaps_absent": [OWNERSHIP_UNKNOWN]}
# fixed: the grant's EncryptionContextEquals is {aws:s3:arn: the receipts
# bucket}. S3 sends aws:s3:arn = the PII bucket's ARN (Bucket Key on) or an
# object's ARN (off; the setting is not stated, so both are tried): neither
# equals it, so the grant does not apply and nothing else allows: no
# decrypt, no path. The exit code is 0: DARB-POST-007 is low and there is
# no gap.
E["25_kms_grant/fixed"] = {"derived_from": "phase 2 fixed: the grant is constrained to another bucket's encryption context",
                           "exit_code": 0, "findings": [no_default_deny(NS_PAYMENTS)],
                           "absent": ABSENT_PII, "notes": [kms_runtime_note(PII_KEY)]}

# 27 - a grant to a role of another account (review of darb#4). The PII
# bucket and key are in 111122223333; the key policy names only
# role/key-admin; the bucket policy lets role/reader of 444455556666 read
# the objects, and reader's identity policy has s3:GetObject on them, no kms
# permission; aws_kms_grant gives reader Decrypt. The cluster is in
# 444455556666: api (public LoadBalancer, 1000) runs as payments/api, whose
# IRSA role is reader (trust: :sub and :aud exact).
# What the KMS documentation says, read for this review (DESIGN.md 6, KMS
# grants): "Cross-account access requires permission in the key policy of
# the KMS key and in an IAM policy in the external user's account" and
# "Neither the key policy nor the IAM policy alone is sufficient" (Allowing
# users in other accounts to use a KMS key); the same page, Step 2: users of
# the external account "cannot use the KMS key until you attach IAM policies
# that delegate those permissions, or use grants to manage access to the KMS
# key"; Grants in AWS KMS: the grantee "can be in the same account as the
# KMS key or a different account" and uses the permissions "just as they
# would if the permissions came from a key policy or IAM policy". No page
# says that a grant alone is enough across accounts, and none says it is
# not: the decrypt is UNKNOWN. The path needs that unknown allow:
# unconfirmed, confidence low, worst case 1000 x 810 = 810; 810 x 900 = 729,
# critical; undecided names the grant and the other account.
# Cut: the cross-account read needs both sides: reader's identity
# statement (explicit: revoke, 3) and the bucket policy naming reader
# exactly (explicit: revoke, 4): the read costs 3. The decrypt rests only on
# the grant: removing reader's identity policies changes nothing (they
# grant no kms action), so its one side is the grant: resource, revoke, 4.
# The derived read is cut at the read (3 < 4), identity side; its other
# side is the bucket policy (4). The alternative sharing no edge is the
# decrypt (the grant, 4), cheaper than the IRSA trust (7).
# DARB-POST-007 on payments (cluster in 444455556666). The scan has a
# Terraform key: the runtime grants note. Block Public Access and Object
# Ownership are stated: no gap. Exit 1 (critical).
ACCT_B = "444455556666"
PROD_B = f"arn:aws:eks:us-east-1:{ACCT_B}:cluster/prod"
API_B = f"k8s:{PROD_B}/payments/Deployment/api"
SA_API_B = f"k8s:{PROD_B}/payments/ServiceAccount/api"
NS_PAYMENTS_B = f"k8s:{PROD_B}//Namespace/payments"
READER_B = f"arn:aws:iam::{ACCT_B}:role/reader"
XREAD = f"CAN_READ {READER_B} -> {PII}"
XDECRYPT = f"CAN_DECRYPT[for {PII}] {READER_B} -> {PII_KEY}"
# Item 9 (written by hand before the engine changed): the bucket policy
# names reader by its exact ARN (statement ReaderInAccountB, Allow
# s3:GetObject on the objects): the pair (reader, PII) is likely intended.
# Its derived read, and the read and decrypt under it, are no longer cut
# (as a declared intended access): the fix is the route into reader, the
# IRSA trust (:sub and :aud exact: revoke, trust, 7), with no other side;
# no alternative (RUNS_AS is never one). The finding names the pair and the
# workload whose declaration would confirm it, api (reader is its own IRSA
# role). Score, status and undecided are unchanged.
# Review of #17: likely intended is darb's inference, not the user's
# decision, so the read is not uncuttable: each side of its underlying
# edges costs 90 more (above every other side, below RUNS_AS's 100;
# SCORING.md 4.1), and a side resting only on a resolve step does not
# count. The cut is still the trust (7); the alternative sharing no edge
# is now the likely read itself, at its cheapest side: reader's explicit
# identity statement, revoke, 3 + 90 = 93 (the bucket policy side, 4 + 90,
# and the grant, 4 + 90, are dearer). The cut does not take the pair.
XTRUST = f"ASSUMES {SA_API_B} -> {READER_B}"
E["27_kms_grant_cross_account/vulnerable"] = {
    "derived_from": "review of darb#4: a KMS grant to a role of another account with no kms permission of its own", "exit_code": 1,
    "findings": [
        path_finding("DARB-PATH-001", API_B, PII, [f"RUNS_AS {SA_API_B}", f"ASSUMES {READER_B}", f"CAN_READ_PLAINTEXT {PII}"],
                     729, "critical", [XTRUST], [XREAD], confirmed=False, confidence="low", defaults=IRSA_DEFAULTS,
                     undecided=["aws_kms_grant.reader", "another account"],
                     fix=[step(XTRUST, "trust", "revoke", 7)], other_side=[],
                     alternative_detail=[step(XREAD, "identity", "revoke", 93)],
                     likely_intended=[{"principal": READER_B, "resource": PII, "declare": [API_B], "cut": False}]),
        no_default_deny(NS_PAYMENTS_B)],
    "notes": [kms_runtime_note(PII_KEY)], "gaps_absent": [OWNERSHIP_UNKNOWN]}
# fixed: reader's identity policy also has an explicit Deny of kms:Decrypt
# on account A's keys. A grant "can allow access to a KMS key, but not deny
# access" (Grants in AWS KMS), and no principal has access unless it is
# "provided explicitly and never denied" (Controlling access): the Deny
# refuses the decrypt whatever the grant does. No decrypt, no path; exit 0.
E["27_kms_grant_cross_account/fixed"] = {
    "derived_from": "review of darb#4, fixed: the grantee's identity policy denies kms:Decrypt", "exit_code": 0,
    "findings": [no_default_deny(NS_PAYMENTS_B)],
    "absent": ABSENT_PII, "notes": [kms_runtime_note(PII_KEY)]}

# 26 - acme-partner-exports (pii): Object Ownership ObjectWriter (ACLs
# enabled) and a public-read bucket ACL (AllUsers READ); Block Public Access
# blocks and restricts public policies but neither blocks nor ignores public
# ACLs; no bucket policy; SSE-S3 by default. The bucket ACL's READ only
# lists objects: no read of the data, no CAN_READ edge, no DARB-PATH-003.
# restrict_public_buckets is true: no DARB-POST-005. The object ACLs are not
# collected and may grant anyone read: one not-modelled gap naming the
# bucket, which also says the bucket ACL lets anyone list it; the S3 ACLs
# note names it. No finding, a gap over tolerance: exit 3.
EXPORTS_26 = "arn:aws:s3:::acme-partner-exports"
E["26_s3_acl/vulnerable"] = {"derived_from": "phase 2: ACLs enabled and a public-read bucket ACL", "exit_code": 3, "findings": [],
                             "absent": [{"rule": "DARB-PATH-003", "jewel": EXPORTS_26}, {"rule": "DARB-POST-005", "resource": EXPORTS_26}],
                             "gaps": [{"kind": "not-modelled", "contains": ["ACLs are enabled (Object Ownership ObjectWriter)",
                                                                            "object ACLs are not collected", "AllUsers"]}],
                             "notes": [{"subject": "S3 ACLs", "contains": [EXPORTS_26]}]}
# fixed: BucketOwnerEnforced, no ACL resource, Block Public Access on: no
# gap, no S3 ACLs note, no finding: exit 0.
E["26_s3_acl/fixed"] = {"derived_from": "phase 2 fixed: ACLs disabled (BucketOwnerEnforced)", "exit_code": 0, "findings": [],
                        "absent": [{"rule": "DARB-PATH-003", "jewel": EXPORTS_26}],
                        "gaps_absent": ["ACLs are enabled", OWNERSHIP_UNKNOWN], "notes_absent": ["S3 ACLs"]}

# 13 - scenario 4 of phase 2 (a bucket the plan creates, no ownership
# setting): the plan creates aws_s3_bucket.customer_pii with no
# aws_s3_bucket_ownership_controls: ACLs disabled by the documented
# default, no ownership gap, and the bucket is not named in an S3 ACLs
# note. Static mode cannot tell a new bucket from an imported one: one
# ownership gap (the exit code was 3 already).
for v in ("vulnerable", "fixed"):
    E[f"13_module_for_each/{v}"]["gaps_absent"] = [OWNERSHIP_UNKNOWN]
    E[f"13_module_for_each/{v}"]["notes_absent"] = ["S3 ACLs"]
    STATIC[f"13_module_for_each/{v}"]["gaps"] = [{"kind": "unresolved", "contains": [OWNERSHIP_UNKNOWN]}]

# 22 dominance: its PII bucket (static Terraform) has no
# aws_s3_bucket_ownership_controls: one ownership gap over tolerance; no
# finding reaches --fail-on high, so the exit code is 3 (it was 0).
E["22_direct_and_escalation/dominance"]["exit_code"] = 3
E["22_direct_and_escalation/dominance"]["gaps"] = [{"kind": "unresolved", "contains": [OWNERSHIP_UNKNOWN]}]

# 28 - intended access reached by another route (decided after the
# real-account test, before the engine changed). payments/api (public
# LoadBalancer) reads the PII bucket through its own role payments-api
# (trust pinned to payments:api), and etl/etl-job through its own role
# etl-reader; both are declared intended_access on the whole bucket. The
# trust of etl-reader checks :aud only, so api's token also assumes it.
# Only the route through a workload's own identity is protected (DESIGN.md
# 9.1): api's route through payments-api and etl-job's route through
# etl-reader are kept and their edges are uncuttable for every finding;
# api -> etl-reader -> PII is another route of a declared pair and stays a
# DARB-PATH-001, with a note naming the pair. etl-job reaches the bucket
# only through its own route: no finding.
# Score: exposure 1000 (public LoadBalancer), 3 edges (810): likelihood
# 810; pii 900 x blast radius 1000 (one jewel): 810 x 900 / 1000 = 729,
# critical. Cut (SCORING.md 4.1): RUNS_AS api -> SA api is on api's
# protected route (uncuttable); etl-reader's read (explicit, revoke 3) and
# decrypt (explicit, revoke 3; key policy default, narrow 2) are on
# etl-job's protected route (uncuttable). The only edge left is ASSUMES
# SA api -> etl-reader: its trust side is :aud only, broad: narrow, 5 -
# pin :sub - never the LoadBalancer. No identity side (a service account
# has no identity policy) and no alternative cut sharing no edge with it.
# DARB-POST-001 on etl-reader: base high 600. DARB-POST-007 in payments and
# etl: 245, low. The key has rotation on and Block Public Access is on: no
# DARB-POST-006, no DARB-POST-005; every grant names its ARN: no POST-008.
ETL_READER = f"arn:aws:iam::{ACCT}:role/etl-reader"
ETL_JOB = f"k8s:{PROD}/etl/Deployment/etl-job"
NS_ETL = f"k8s:{PROD}//Namespace/etl"
OTHER_ROUTE = f"ASSUMES {SA_API} -> {ETL_READER}"
INTENDED_28 = [{"principal": p, "action": "s3:GetObject", "resource": f"{PII}/*", "status": "verified"} for p in (API, ETL_JOB)]
E["28_intended_other_route/vulnerable"] = {
    "derived_from": "real-account test: an intended pair reached by an unintended route",
    "findings": [path_finding("DARB-PATH-001", API, PII,
                              [f"RUNS_AS {SA_API}", f"ASSUMES {ETL_READER}", f"CAN_READ_PLAINTEXT {PII}"],
                              729, "critical", [OTHER_ROUTE], defaults=IRSA_DEFAULTS,
                              fix=[step(OTHER_ROUTE, "trust", "narrow", 5)], other_side=[], alternative_detail=[]),
                 posture("DARB-POST-001", ETL_READER, 600, "high"),
                 no_default_deny(NS_PAYMENTS), no_default_deny(NS_ETL)],
    "absent": [{"rule": "DARB-PATH-002", "jewel": PII}],
    "intended_access": INTENDED_28,
    "notes": [{"subject": "Intended access reached by another route",
               "contains": [f"{API} reads {PII}/* as declared, through its own identity",
                            "1 other route reaches it too and is reported"]}]}
# fixed: etl-reader's trust pins :sub to etl:etl-runner. api's token no
# longer assumes it: no other route, no path finding, no note; both
# declared accesses still verified.
E["28_intended_other_route/fixed"] = {
    "derived_from": "real-account test fixed: the unintended route's trust pins :sub",
    "findings": [no_default_deny(NS_PAYMENTS), no_default_deny(NS_ETL)],
    "absent": ABSENT_PII, "intended_access": INTENDED_28,
    "notes_absent": ["Intended access reached by another route"]}

# 29 - IAM users as entry points (item 4, decided after the real-account
# test; written by hand before the engine changed). Snapshot only, account
# 111122223333, no Kubernetes. The PII bucket (DataClass pii) is SSE-S3,
# except in the rewrite variants (SSE-KMS, a customer managed key with the
# default key policy: the account root, kms:*). A user with an active
# access key (credential report access_key_N_active) is an entry of reason
# credential-leak, exposure 700 (approved table). Arithmetic, per-mille,
# floor after each product, blast radius 1000 (one classified jewel):
#   direct, 1 edge:   entry 700 x path factor 1000 (1 edge) = likelihood 700;
#                     impact pii 900 x blast 1000 = 900; 700 x 900 = 630, high.
#   escalation or lateral move, 2 edges:
#                     entry 700 x path factor 900 (2 edges) = likelihood 630;
#                     impact 900; 630 x 900 = 567, high.
# Prices (SCORING.md 4.1): an IAM escalation's identity side is narrow 2 /
# revoke 4; an IAM action has no resource policy, so no other side. A read
# granted by an inline s3:GetObject on "<PII ARN>/*" is explicit: revoke,
# identity, 3. Nothing after an "any permission" node is cuttable (4.2).
CI = f"arn:aws:iam::{ACCT}:user/ci"
REPORTS = f"arn:aws:iam::{ACCT}:user/reports"
ROOT_29 = f"arn:aws:iam::{ACCT}:root"
KEY_29 = f"arn:aws:kms:us-east-1:{ACCT}:key/29292929-2929-2929-2929-292929292929"
ABSENT_PII_29 = [{"rule": "DARB-PATH-002", "jewel": PII}]

# Item 21 (the credential cut; written by hand before the engine changed).
# A credential-leak entry is the principal's access keys, a node of its
# own: HOLDS_KEY "<ARN>#access-keys" -> the principal starts every path
# from it. Like EXPOSED_TO it is the entry's exposure (700), not a hop, so
# no score changes. The finding still names, locates and fingerprints the
# principal (entry and fingerprint unchanged). Its one side: credential,
# revoke, 9 for a user (above MAPS_TO's 8 and every policy fix), 1 for the
# root; a manual step whose CLI darb shows and never runs. A key cut loses
# every tie with a cut of the same known cost, though it is the closest to
# the entry (tie_nine). Consequences, variant by variant:
#   - the path gains its first step, "HOLDS_KEY <principal>";
#   - where the chosen cut is a policy fix and no cheaper cut shares no
#     edge with it, the key is the alternative (9): leak_direct, the any-
#     permission escalations (nothing after the node is cuttable), the
#     unknown rewrites (resolve steps are not alternatives);
#   - where an alternative of 3 or 4 existed, it stays (cheaper than 9);
#   - root_key: no change after the root breaks the read, but the key comes
#     before it: the cut is the root's key, 1; no alternative.
def holds_key(principal):
    # (Corrected after the first full run: the node's identity was first
    # "access keys of <ARN>"; a space in an identity breaks every reader of
    # "KIND from -> to", the HTML path view's test included. It is now
    # "<ARN>#access-keys", as a KMS grant is "<key>#grant/<id>".)
    return f"HOLDS_KEY {principal}#access-keys -> {principal}"


def key_step(principal, cost=9, policy=None):
    return step(holds_key(principal), "credential", "revoke", cost, policy)


def key_policy(user, *endings):
    # The manual step (internal/access/accesskeys.go): every active key in
    # one step, masked to its last four characters; none known: list first.
    name = user.rsplit("/", 1)[-1]
    head = f"IAM user {user}: deactivate every active access key, then delete it once nothing uses it (manual; darb does not run it). "
    if not endings:
        return (head + f"Its keys are not in the input: list them first, aws iam list-access-keys --user-name {name}; "
                f"then, for each active one, aws iam update-access-key --user-name {name} --access-key-id <id> --status Inactive")
    return head + "; ".join(f"aws iam update-access-key --user-name {name} --access-key-id <the key ending {e}> --status Inactive"
                            for e in endings)


def leak_direct(entry, *, also_fixes=None, status=None, undecided=None, key=None):
    # reports reads the bucket with its own key: 630. Cut: its explicit
    # read, revoke, identity, 3; no bucket policy. Item 21: the alternative
    # sharing no edge is the key (9), stated with its policy where key is.
    read = f"CAN_READ {entry} -> {PII}"
    confirmed = status in (None, "confirmed")
    return path_finding("DARB-PATH-001", entry, PII, [f"HOLDS_KEY {entry}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high", [read],
                        [holds_key(entry)],
                        confirmed=confirmed, status=status, confidence="high" if confirmed else "low", undecided=undecided,
                        fix=[step(read, "identity", "revoke", 3)], other_side=[],
                        alternative_detail=[key_step(entry, policy=key)], also_fixes=also_fixes)


def leak_escalation(via, target, cut, cut_step, alt=None, alt_step=None):
    # ci escalates (or moves) to target, which reads the bucket: 567.
    # Item 21: with no other alternative, ci's key is it (9).
    if alt is None:
        alt, alt_step = holds_key(CI), key_step(CI)
    return path_finding("DARB-PATH-002", CI, PII, [f"HOLDS_KEY {CI}", f"CAN_ESCALATE {target}", f"CAN_READ_PLAINTEXT {PII}"],
                        567, "high", [cut], [alt], fix=[cut_step], other_side=[], alternative_detail=[alt_step])


CREATE_KEY = f"CAN_ESCALATE[iam:create-access-key] {CI} -> {REPORTS}"
READ_REPORTS = f"CAN_READ {REPORTS} -> {PII}"
# vulnerable: ci may iam:CreateAccessKey on "*"; reports has one key (< 2):
# ci mints a key for reports and reads as reports. Cut: the CreateAccessKey
# grant on "*" is broad: narrow, identity, 2 < the read (revoke, 3); the
# alternative sharing no edge is that read. reports is an entry of its own
# (630); its cut, the read, also breaks ci's path (also_fixes).
E["29_credential_leak/vulnerable"] = {
    "derived_from": "item 4: CreateAccessKey to another user with one key", "findings": [
        leak_escalation("create-access-key", REPORTS, CREATE_KEY, step(CREATE_KEY, "identity", "narrow", 2),
                        READ_REPORTS, step(READ_REPORTS, "identity", "revoke", 3)),
        leak_direct(REPORTS, also_fixes=[{"rule": "DARB-PATH-002", "entry": CI, "jewel": PII}])]}
# admin_user (item 26): a real administrator. ci may iam:CreateAccessKey on
# "*"; break-glass holds AdministratorAccess alone (no Deny, no boundary)
# and no active key, so it is no entry; the bucket is tagged Confidential.
# ci mints a key for break-glass: HOLDS_KEY (not a hop), CAN_ESCALATE
# break-glass, CAN_READ_PLAINTEXT: 2 counted edges (900); 700 x 900 = 630;
# x confidential 700 = 441, medium; the path takes over break-glass: 450,
# high. Cut: break-glass may rewrite its own policies, so nothing after it
# holds (scenario 6): the hop into it, ci's CreateAccessKey on "*", broad:
# narrow, identity, 2. The alternative sharing no edge: detach
# AdministratorAccess, AWS owned, one change breaking the read and the
# self-escalation, priced at the dearest revoke (4), as scenario 6; ci's
# key (9) is dearer. DARB-POST-008 on break-glass (every action on every
# resource), reached through ci: 600, high.
# (Corrected after the first run: the detach also breaks break-glass's own
# iam:CreateAccessKey and iam:CreateLoginProfile on ci, which lead back to
# break-glass through ci's CreateAccessKey: the cut must break that cycle
# too, so the alternative names four edges, one change, 4.)
BREAK_GLASS = "arn:aws:iam::111122223333:user/break-glass"
CREATE_KEY_BG = f"CAN_ESCALATE[iam:create-access-key] {CI} -> {BREAK_GLASS}"
READ_BG = f"CAN_READ {BREAK_GLASS} -> {PII}"
ESCALATE_BG = f"CAN_ESCALATE[iam:modify-policy] {BREAK_GLASS} -> {BREAK_GLASS}"
BG_KEY_CI = f"CAN_ESCALATE[iam:create-access-key] {BREAK_GLASS} -> {CI}"
BG_LOGIN_CI = f"CAN_ESCALATE[iam:login-profile] {BREAK_GLASS} -> {CI}"
E["29_credential_leak/admin_user"] = {
    "derived_from": "item 26: CreateAccessKey to a user with AdministratorAccess", "findings": [
        floored(path_finding("DARB-PATH-002", CI, PII, [f"HOLDS_KEY {CI}", f"CAN_ESCALATE {BREAK_GLASS}", f"CAN_READ_PLAINTEXT {PII}"],
                             441, "medium", [CREATE_KEY_BG], [BG_KEY_CI, BG_LOGIN_CI, ESCALATE_BG, READ_BG],
                             fix=[step(CREATE_KEY_BG, "identity", "narrow", 2)], other_side=[],
                             # Item 43 (approved): one detach, one step at 4.
                             alternative_detail=[step(BG_KEY_CI, "identity", "revoke", 4, ADMIN_ACCESS,
                                                      edges=[BG_KEY_CI, BG_LOGIN_CI, ESCALATE_BG, READ_BG])])),
        broad_grant(BREAK_GLASS)]}
# fixed: CreateAccessKey only on ci's own ARN: no lateral move.
E["29_credential_leak/fixed"] = {"derived_from": "item 4 fixed: CreateAccessKey on the user itself",
                                 "findings": [leak_direct(REPORTS)], "absent": ABSENT_PII_29}
# two_keys: reports already has two keys (one inactive): CreateAccessKey
# fails (the limit is two per user), so no edge.
# Item 21: the key step names the one active key (AKIAEXAMPLEREPORTS01).
E["29_credential_leak/two_keys"] = {"derived_from": "item 4: the target has two keys, one inactive",
                                    "findings": [leak_direct(REPORTS, key=key_policy(REPORTS, "TS01"))], "absent": ABSENT_PII_29}
# two_active_keys (item 21): reports has two active keys (...TS01 and
# ...TS03): one step deactivates both, one cost (9): the leaked key may be
# either. ci may CreateAccessKey on "*", but reports is at the limit of two
# keys: no lateral move (as two_keys).
E["29_credential_leak/two_active_keys"] = {"derived_from": "item 21: two active keys, one step",
                                           "findings": [leak_direct(REPORTS, key=key_policy(REPORTS, "TS01", "TS03"))],
                                           "absent": ABSENT_PII_29}
# tie_nine (item 21): ci may iam:CreateAccessKey on r1, r2 and r3 (one
# statement per ARN: explicit, revoke, identity, 4 each); none has a key
# (not entries); each reads the bucket with an explicit inline grant
# (revoke, identity, 3). PATH-002 ci -> PII through each, 567. The
# cheapest policy cut: the three reads, 3 x 3 = 9 (each pair: min(4, 3) =
# 3), as cheap as ci's key (9), which is closer to the entry. The tie goes
# to the policy cut: a key cut loses every tie (deactivating a key stops
# whatever uses it; a policy fix only what the path needs). The
# alternative: the key (9 < the escalations, 12). The three paths score
# the same (567, 3 edges); the primary is the first found, in the graph's
# edge order, which follows node IDs (hashes), not names: through r3.
# (Corrected after the first run: the derivation said r1, "the first of
# the three" by name, without grounds; pick keeps the first of equals.)
R_29 = [f"arn:aws:iam::{ACCT}:user/r{i}" for i in (1, 2, 3)]
READS_R = [f"CAN_READ {r} -> {PII}" for r in R_29]
E["29_credential_leak/tie_nine"] = {
    "derived_from": "item 21: a policy cut of 9 ties with the key", "findings": [
        path_finding("DARB-PATH-002", CI, PII, [f"HOLDS_KEY {CI}", f"CAN_ESCALATE {R_29[2]}", f"CAN_READ_PLAINTEXT {PII}"],
                     567, "high", READS_R, [holds_key(CI)], fix=[step(r, "identity", "revoke", 3) for r in READS_R],
                     other_side=[], alternative_detail=[key_step(CI)])],
    "absent": [{"rule": "DARB-PATH-001", "jewel": PII}]}
# rewrite_both: ci may s3:PutBucketPolicy on the bucket and kms:PutKeyPolicy
# on its key, and reads nothing itself. CAN_ESCALATE[rewrite-resource-policy]
# ci -> "ci with the resource policies it can rewrite granting it" (identity
# ci's ARN) is structural, uncuttable; that node reads the bucket through
# the rewritten bucket policy and decrypts through the rewritten key policy.
# Each of its edges is cut where the Put* is granted: the read, by ci's
# PutBucketPolicy on the bucket ARN (explicit: revoke, identity, 4; no
# bucket policy); the decrypt, by ci's PutKeyPolicy on the key ARN
# (explicit: revoke, identity, 4) or by the key policy, which grants
# PutKeyPolicy through the account root (kms:*, broad: narrow, resource,
# 2). The derived read is cut at the decrypt (2 < 4), the key policy; the
# alternative is the read (4).
DEC_29 = f"CAN_DECRYPT[for {PII}] {CI} -> {KEY_29}"
READ_29 = f"CAN_READ {CI} -> {PII}"
E["29_credential_leak/rewrite_both"] = {
    "derived_from": "item 4: PutBucketPolicy and PutKeyPolicy on an SSE-KMS bucket", "findings": [
        path_finding("DARB-PATH-002", CI, PII, [f"HOLDS_KEY {CI}", f"CAN_ESCALATE {CI}", f"CAN_READ_PLAINTEXT {PII}"], 567, "high",
                     [DEC_29], [READ_29], fix=[step(DEC_29, "resource", "narrow", 2)],
                     other_side=[step(DEC_29, "identity", "revoke", 4)],
                     alternative_detail=[step(READ_29, "identity", "revoke", 4)])]}
# rewrite_bucket_only: the bucket policy alone gives a read, never the
# decrypt (every other edge is evaluated as usual): no path.
E["29_credential_leak/rewrite_bucket_only"] = {"derived_from": "item 4: PutBucketPolicy without the key",
                                               "findings": [], "absent": ABSENT_PII_29}
# version_limit: ci's managed policy ci-tools has 5 versions (the maximum)
# and ci has no iam:DeletePolicyVersion: CreatePolicyVersion fails, no edge.
E["29_credential_leak/version_limit"] = {"derived_from": "item 4: CreatePolicyVersion at five versions",
                                         "findings": [], "absent": ABSENT_PII_29}
# version_room: 4 versions: ci writes a fifth allowing everything, set as
# default (--set-as-default needs no SetDefaultPolicyVersion): any
# permission. Cut: CreatePolicyVersion on the policy's ARN, explicit:
# revoke, identity, 4; nothing after the node is cuttable: no alternative.
MODIFY_29 = f"CAN_ESCALATE[iam:modify-policy] {CI} -> {CI}"
E["29_credential_leak/version_room"] = {"derived_from": "item 4: CreatePolicyVersion with room for a version",
                                        "findings": [leak_escalation("modify-policy", CI, MODIFY_29, step(MODIFY_29, "identity", "revoke", 4))]}
# attach_user_policy: iam:AttachUserPolicy on ci's own ARN: any
# permission; the same cut.
E["29_credential_leak/attach_user_policy"] = {"derived_from": "item 4: AttachUserPolicy on itself",
                                              "findings": [leak_escalation("modify-policy", CI, MODIFY_29, step(MODIFY_29, "identity", "revoke", 4))]}
# put_group_policy: iam:PutGroupPolicy on ci-group, a group ci is in: the
# group's policies are ci's: any permission; the same cut.
E["29_credential_leak/put_group_policy"] = {"derived_from": "item 4: PutGroupPolicy on its own group",
                                            "findings": [leak_escalation("modify-policy", CI, MODIFY_29, step(MODIFY_29, "identity", "revoke", 4))]}
# boundary: ci's inline policy reads the bucket (explicit) but its boundary
# (boundary-sqs) allows sqs, and the user's own DeleteUserPermissions-
# Boundary, only: no direct path. (Corrected before the first run: a
# boundary limits IAM actions too, so the first fixture's sqs-only boundary
# also blocked the delete; the engine was right.) iam:DeleteUserPermissions-
# Boundary on itself -> "ci without boundary", which reads with ci's own
# policies. Cut: that read, ci's explicit grant: revoke, identity, 3, below
# the escalation (DeleteUserPermissionsBoundary on ci's ARN, explicit:
# revoke, identity, 4), its alternative.
BOUND_29 = f"CAN_ESCALATE[iam:boundary] {CI} -> {CI}"
E["29_credential_leak/boundary"] = {"derived_from": "item 4: DeleteUserPermissionsBoundary on itself",
                                    "findings": [leak_escalation("boundary", CI, READ_29, step(READ_29, "identity", "revoke", 3),
                                                                 BOUND_29, step(BOUND_29, "identity", "revoke", 4))],
                                    "absent": [{"rule": "DARB-PATH-001", "jewel": PII}]}
# set_default_version: ci-tools v1 (default) allows sqs; v2 reads the
# bucket; ci may iam:SetDefaultPolicyVersion on it -> "ci with ci-tools at
# v2". Cut: v2's explicit read: revoke, identity, 3 (the escalation,
# SetDefaultPolicyVersion on the policy ARN, explicit, 4, is the
# alternative).
SETDEF_29 = f"CAN_ESCALATE[iam:set-default-version] {CI} -> {CI}"
E["29_credential_leak/set_default_version"] = {"derived_from": "item 4: SetDefaultPolicyVersion to a broader version",
                                               "findings": [leak_escalation("set-default-version", CI, READ_29, step(READ_29, "identity", "revoke", 3),
                                                                            SETDEF_29, step(SETDEF_29, "identity", "revoke", 4))]}
# add_to_group: iam:AddUserToGroup on readers, whose inline policy reads
# the bucket -> "ci in the groups it can join". Cut: the group's explicit
# read, revoke, identity, 3; the escalation (4) is the alternative.
JOIN_29 = f"CAN_ESCALATE[iam:add-to-group] {CI} -> {CI}"
E["29_credential_leak/add_to_group"] = {"derived_from": "item 4: AddUserToGroup to a group that reads",
                                        "findings": [leak_escalation("add-to-group", CI, READ_29, step(READ_29, "identity", "revoke", 3),
                                                                     JOIN_29, step(JOIN_29, "identity", "revoke", 4))]}
# login_profile: reports has no password, no MFA and no access key (not an
# entry); ci may iam:CreateLoginProfile on it -> "reports console session"
# (identity reports's ARN). Cut: reports's explicit read, revoke, 3; the
# escalation (CreateLoginProfile on reports's ARN, explicit, 4) is the
# alternative.
LOGIN_29 = f"CAN_ESCALATE[iam:login-profile] {CI} -> {REPORTS}"
E["29_credential_leak/login_profile"] = {"derived_from": "item 4: CreateLoginProfile for a user without a password or MFA",
                                         "findings": [leak_escalation("login-profile", REPORTS, READ_REPORTS, step(READ_REPORTS, "identity", "revoke", 3),
                                                                      LOGIN_29, step(LOGIN_29, "identity", "revoke", 4))]}
# login_profile_mfa: reports has an MFA device: console sign-in needs it:
# no edge, no path.
E["29_credential_leak/login_profile_mfa"] = {"derived_from": "item 4: the target has MFA", "findings": [], "absent": ABSENT_PII_29}
# root_key: the credential report's <root_account> row has an active key:
# DARB-POST-009 (root has active access keys), base critical 850,
# confidence high: 850, critical; and the root is a credential-leak entry.
# The root reads the bucket (no bucket policy denies it): 630; no policy
# restricts the root, so no change breaks the edge: no fix within
# constraints (no chokepoints). Item 21: the root's key comes before the
# root: the cut is deactivating it, credential, revoke, 1; nothing else is
# cuttable, so no alternative. The step names the key without an ID (the
# credential report has none; there is no ListAccessKeys for the root).
ROOT_KEY_POLICY = ("the account root user: deactivate every active access key, then delete it once nothing uses it "
                   "(manual; darb does not run it). aws iam update-access-key --access-key-id <the key> --status Inactive "
                   "(signed in as the root user; the root should have no access key)")
E["29_credential_leak/root_key"] = {"derived_from": "item 4: the root user has an active access key", "findings": [
    posture("DARB-POST-009", ROOT_29, 850, "critical"),
    path_finding("DARB-PATH-001", ROOT_29, PII, [f"HOLDS_KEY {ROOT_29}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high",
                 [holds_key(ROOT_29)], fix=[key_step(ROOT_29, 1, ROOT_KEY_POLICY)], other_side=[], alternative_detail=[])]}
# Unknown rewrites (review of item 4: UNKNOWN is never safe, so an unknown
# Put* keeps its rewrite edge, UNKNOWN; dominance hides it when a direct
# path holds). The bucket is SSE-S3.
# rewrite_unknown_condition: ci may s3:PutBucketPolicy on the bucket only
# under aws:PrincipalOrgID = o-exampleorg1, which the input cannot decide;
# ci reads nothing itself. The rewrite edge is UNKNOWN (an unknown allow):
# the path is unconfirmed, confidence low, at its worst case: entry 700 x
# path factor 900 (2 edges) = 630; x impact 900 = 567, high; undecided
# names the key and the Put*. Cut: the read of "ci with the bucket policy
# rewritten" is priced where the PutBucketPolicy is granted: ci's grant,
# applying only under the unknown condition: resolve, identity, 0, by
# assume: {"aws:PrincipalOrgID": [...]}; no bucket policy. The rewrite edge
# itself is structural: no alternative.
ASSUME_ORG = 'assume: {"aws:PrincipalOrgID": [...]} in darb.yaml'
E["29_credential_leak/rewrite_unknown_condition"] = {
    "derived_from": "item 4 review: an unknown PutBucketPolicy and no direct path", "findings": [
        path_finding("DARB-PATH-002", CI, PII, [f"HOLDS_KEY {CI}", f"CAN_ESCALATE {CI}", f"CAN_READ_PLAINTEXT {PII}"], 567, "high",
                     [READ_29], [holds_key(CI)], confirmed=False, confidence="low", undecided=["aws:PrincipalOrgID", "s3:PutBucketPolicy"],
                     fix=[step(READ_29, "identity", "resolve", 0, resolve=ASSUME_ORG)], other_side=[],
                     alternative_detail=[key_step(CI)])]}
# rewrite_unknown_managed: ci's only policy is an AWS managed policy not in
# the snapshot: an unknown document may grant anything, s3:GetObject
# included, so a direct path holds: PATH-001, entry 700 x path factor 1000
# (1 edge) = 700; x 900 = 630, high, unconfirmed, low. The same unknown
# may grant PutBucketPolicy, and iam:AttachUserPolicy on ci itself: the
# rewrite path and the "any permission" path are dominated (their source
# reaches the bucket directly at the same status) and hidden, but their
# edges stay in the cut (DESIGN.md 8). Cut, every step resting on the
# unknown policy only: resolve, identity, 0, by
# tools/refresh-managed-policies: the escalation into "ci with any
# permission" (nothing after that node is cuttable), and the read, one
# step for the direct read and the rewritten principal's read, which break
# with the same change into the same jewel (one unit, DESIGN.md 9.1). The
# search meets CAN_ESCALATE before CAN_READ_PLAINTEXT. No alternative.
# (Corrected before review: the first derivation missed that the unknown
# policy may also grant the self escalation, as scenario 19's variant
# shows; the engine was right.)
E["29_credential_leak/rewrite_unknown_managed"] = {
    "derived_from": "item 4 review: an unknown managed policy, which may also grant the read itself", "findings": [
        path_finding("DARB-PATH-001", CI, PII, [f"HOLDS_KEY {CI}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high", [MODIFY_29, READ_29],
                     [holds_key(CI)], confirmed=False, confidence="low",
                     undecided=["DarbExampleNotInSnapshot", "tools/refresh-managed-policies"],
                     # Item 43 (approved): one resolve, one step.
                     fix=[step(MODIFY_29, "identity", "resolve", 0, NOT_IN_SNAPSHOT, "tools/refresh-managed-policies",
                               edges=[MODIFY_29, READ_29])],
                     other_side=[], alternative_detail=[key_step(CI)])],
    "absent": ABSENT_PII_29}
# rewrite_unknown_direct: the unknown PutBucketPolicy and an explicit
# s3:GetObject: one direct finding, 630, confirmed, with the fingerprint of
# a direct read; no PATH-002. Cut: the explicit read, revoke, 3.
# Item 40 (approved): the rewrite is an edge even beside the direct read,
# so the cut must also stop it: ci's PutBucketPolicy holds only in the
# organization (aws:PrincipalOrgID, unknown), so the rewritten read is
# resolved, cost 0 (assume the key), and the remediation is pending
# resolution. The old "complete" cut of the read alone was the hole: in
# the organization, ci would rewrite the bucket policy and read again.
E["29_credential_leak/rewrite_unknown_direct"] = {
    "derived_from": "item 4 review: an unknown PutBucketPolicy beside a direct read", "findings": [
        path_finding("DARB-PATH-001", CI, PII, [f"HOLDS_KEY {CI}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high", [READ_29],
                     [holds_key(CI)],
                     fix=[step(READ_29, "identity", "revoke", 3),
                          step(READ_29, "identity", "resolve", 0, f"{CI}#inline/inline", 'assume: {"aws:PrincipalOrgID": [...]} in darb.yaml')],
                     other_side=[], alternative_detail=[key_step(CI)], status="confirmed")],
    "absent": ABSENT_PII_29}
# credential_unknown: no credential report and no ListAccessKeys in the
# snapshot: reports is an entry at the worst case (700), its state unknown:
# unconfirmed, confidence low, the score unchanged (630), undecided names
# it, and a gap names the missing call.
E["29_credential_leak/credential_unknown"] = {
    "derived_from": "item 4: a snapshot without access-key data", "findings": [
        leak_direct(REPORTS, status="unconfirmed", undecided=["credential state", "iam:GetCredentialReport"],
                    key=key_policy(REPORTS))],
    "gaps": [{"kind": "unresolved", "contains": ["iam:GetCredentialReport", "user/reports"]}]}

# 30 - a service-account token Secret (item 15, after the live EKS test;
# written by hand before the engine changed). ci/runner (not exposed: 400)
# may get secrets in kube-system; its token is mounted by default.
# kube-system/scanner is bound to cluster-admin (* on * in *) and its
# legacy token Secret, scanner-admin-token, carries
# kubernetes.io/service-account.name: scanner and type
# kubernetes.io/service-account-token. payments/api (400, token not
# mounted) reads the PII bucket through its own IRSA role payments-api.
# The token Secret is classified secret (1000) by heuristic:sa-token: its
# account controls every service account. Reading it is acting as the
# account in the Kubernetes API (CAN_ESCALATE[sa-token], DESIGN.md 7.2; a
# legacy token is no IRSA identity), whose cluster-admin RBAC creates pods
# as any service account (CAN_ESCALATE[rbac]), payments/api's included.
# runner reaches two classified jewels: blast radius 1000 + 100 x
# floor(log2 2) = 1100.
#   runner -> token (PATH-001): RUNS_AS[k8s-token], CAN_READ_PLAINTEXT:
#     entry 400 x path factor 900 (2 edges) = 360; impact secret 1000 x
#     blast 1100 = 1100, capped at 1000; 360 x 1000 = 360, medium. Cut as
#     scenario 21: the token mount (workload, revoke, 5; closest to the
#     entry) against the RBAC read (rbac, revoke, 5), the alternative; it
#     also breaks the PII path, which starts with it.
#   runner -> PII (PATH-002): RUNS_AS[k8s-token], CAN_READ_PLAINTEXT
#     token, CAN_ESCALATE scanner, CAN_ESCALATE payments/api, ASSUMES
#     payments-api, CAN_READ_PLAINTEXT PII: 6 edges: path factor 1000,
#     900, 810, 729, 656, 590 -> 590; entry 400 x 590 = 236; impact pii 900
#     x blast 1100 = 990; 236 x 990 = 233, low. Cut: the decrypt, as
#     scenario 1 (identity, narrow, 1; key policy, narrow, 2; the read,
#     revoke, 3, the alternative); it also breaks api's own path.
#   api -> PII (PATH-001): 3 edges (810): 400 x 810 = 324; x pii 900 x
#     blast 1000 = 291, medium; the same cut, which also breaks the
#     PATH-002.
# DARB-POST-004 on runner (token mounted by default, the account has RBAC):
# 350, medium. DARB-POST-007 in ci and payments (kube-system runs no
# workload): 245, low.
RUNNER = f"k8s:{PROD}/ci/Deployment/runner"
SA_RUNNER = f"k8s:{PROD}/ci/ServiceAccount/runner"
SA_SCANNER = f"k8s:{PROD}/kube-system/ServiceAccount/scanner"
TOKEN_30 = f"k8s:{PROD}/kube-system/Secret/scanner-admin-token"
NS_CI = f"k8s:{PROD}//Namespace/ci"
MOUNT_30 = f"RUNS_AS[k8s-token] {RUNNER} -> {SA_RUNNER}"
READ_TOKEN_30 = f"CAN_READ_PLAINTEXT {SA_RUNNER} -> {TOKEN_30}"
PII_PATH_30 = [f"RUNS_AS[k8s-token] {SA_RUNNER}", f"CAN_READ_PLAINTEXT {TOKEN_30}", f"CAN_ESCALATE {SA_SCANNER}",
               f"CAN_ESCALATE {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"]
PII_DEFAULTS_30 = sorted(IRSA_DEFAULTS + [AUTOMOUNT_DEFAULT])


def token_read(score, severity, *, confidence="high", also_fixes=None):
    return path_finding("DARB-PATH-001", RUNNER, TOKEN_30, [f"RUNS_AS[k8s-token] {SA_RUNNER}", f"CAN_READ_PLAINTEXT {TOKEN_30}"],
                        score, severity, [MOUNT_30], [READ_TOKEN_30], confidence=confidence, defaults=[AUTOMOUNT_DEFAULT],
                        fix=[step(MOUNT_30, "workload", "revoke", 5)], other_side=[],
                        alternative_detail=[step(READ_TOKEN_30, "rbac", "revoke", 5)], also_fixes=also_fixes)


def token_to_pii(confidence="high"):
    # Item 26: through scanner, bound to cluster-admin: 233 -> 450, high.
    cut, alt = decrypt_cut(ROLE, PII_KEY, PII)
    return floored(path_finding("DARB-PATH-002", RUNNER, PII, PII_PATH_30, 233, "low", cut, alt, confidence=confidence,
                                defaults=PII_DEFAULTS_30, also_fixes=[{"rule": "DARB-PATH-001", "entry": API, "jewel": PII}],
                                **pii_decrypt_fixes(cut, alt)))


def api_to_pii(also_fixes=None):
    cut, alt = decrypt_cut(ROLE, PII_KEY, PII)
    return path_finding("DARB-PATH-001", API, PII, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                        291, "medium", cut, alt, defaults=IRSA_DEFAULTS, also_fixes=also_fixes, **pii_decrypt_fixes(cut, alt))


POSTURE_30 = [posture("DARB-POST-004", RUNNER, 350, "medium", [AUTOMOUNT_DEFAULT]), no_default_deny(NS_CI), no_default_deny(NS_PAYMENTS)]
# Item 26: reading the legacy token of scanner (cluster-admin) takes it
# over: 360 -> 450, high, wherever scanner is cluster-admin (not in fixed).
BOTH_30 = [floored(token_read(360, "medium", also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII}])), token_to_pii(),
           api_to_pii(also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII}])]
E["30_sa_token_secret/vulnerable"] = {"derived_from": "item 15: a cluster-admin token Secret read through RBAC",
                                      "findings": BOTH_30 + POSTURE_30}
# group_grant: cluster-admin is bound to the group
# system:serviceaccounts:kube-system, of which every service account of
# kube-system is a member (Kubernetes › Authenticating › Service account
# tokens): scanner is as privileged, the token is classified secret,
# and the findings are those of the vulnerable variant.
E["30_sa_token_secret/group_grant"] = {"derived_from": "item 15: the privilege through system:serviceaccounts:<ns>",
                                       "findings": BOTH_30 + POSTURE_30}
# annotation_only: the Secret carries the annotation but no type (as a live
# scan whose type-filtered list failed): treated as a token at the worst
# case, the same paths and scores, confidence medium (the token is
# inferred), and a note names it.
E["30_sa_token_secret/annotation_only"] = {
    "derived_from": "item 15: a token recognised by its annotation alone", "findings": [
        floored(token_read(360, "medium", confidence="medium", also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII}])),
        token_to_pii(confidence="medium"), api_to_pii(also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII}])] + POSTURE_30,
    "notes": [{"subject": "Service account tokens by annotation", "contains": [TOKEN_30]}]}
# fixed: scanner is bound to a read-only role (view: get, list, watch
# on pods, services, configmaps): it controls no service account, so the
# token is not classified (unclassified, 400) and it leads nowhere. runner
# reaches no classified jewel: blast 1000. runner -> token: 360 x
# unclassified 400 = 144, low; the same cut, breaking nothing else. api's
# path stays, alone.
E["30_sa_token_secret/fixed"] = {"derived_from": "item 15 fixed: the token's account is not privileged", "findings": [
    token_read(144, "low"), api_to_pii()] + POSTURE_30,
    # (Corrected before the engine changed: the first draft excluded every
    # PATH-001 to PII, api's own path included.)
    "absent": [{"rule": "DARB-PATH-002", "jewel": PII}], "notes": [unclassified_note(TOKEN_30)]}
# other_namespace: runner may get secrets in tools, not kube-system: it
# reads no Secret: no path from it; api's path stays.
E["30_sa_token_secret/other_namespace"] = {"derived_from": "item 15: get secrets in another namespace",
                                           "findings": [api_to_pii()] + POSTURE_30,
                                           "absent": [{"rule": "DARB-PATH-002", "jewel": PII}, {"rule": "DARB-PATH-001", "jewel": TOKEN_30}]}
# explicit_internal: crown_jewels.explicit classifies the token internal
# (400): an explicit classification is never overridden; a note says the
# heuristic would have classified it secret. internal is a classification,
# so it counts in blast radius (1100): runner -> token: 360 x (400 x 1100 =
# 440) = 158, low. The PII path does not depend on the classification:
# 233, low, as in the vulnerable variant.
# Item 26 (approved): the floor applies to both, since it is about taking
# over scanner, not about the data's value: the token stays internal, its
# impact 440, and the score is 450 with the evidence "severity floor: this
# path takes over <scanner>; the explicit classification internal was
# kept".
E["30_sa_token_secret/explicit_internal"] = {
    "derived_from": "item 15: an explicit classification wins over the heuristic", "findings": [
        floored(token_read(158, "low", also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII}])), token_to_pii(),
        api_to_pii(also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII}])] + POSTURE_30,
    "notes": [{"subject": "Classification kept over the sa-token heuristic", "contains": [TOKEN_30, "heuristic:sa-token", "secret"]}]}

# secret_through_token (review of #10: the 5 <-> 5 tie). As vulnerable, plus
# payments/db (DataClass secret), which only cluster-admin (scanner)
# reads: CAN_READ_PLAINTEXT[k8s] and [pod-create] from the same
# ClusterRoleBinding (one change, one unit). runner now reaches three
# classified jewels: blast radius 1000 + 100 x floor(log2 3) = 1100.
#   runner -> db (PATH-002): RUNS_AS[k8s-token], CAN_READ_PLAINTEXT token,
#     CAN_ESCALATE scanner, CAN_READ_PLAINTEXT db: 4 edges: path
#     factor 729; entry 400 x 729 = 291; impact secret 1000 x 1100, capped
#     at 1000; 291 x 1000 = 291, medium. Every edge costs 5: the mount
#     (workload, revoke), the RBAC read of the token (rbac, revoke),
#     deleting the legacy Secret (CAN_ESCALATE[sa-token], workload,
#     revoke) and cluster-admin's read of db (rbac, revoke). A tie: the cut
#     closest to the entry wins (SCORING.md 4.3): the mount. The alternative
#     (sharing no edge with it) is again the closest: the RBAC read of the
#     token, before deleting the Secret. The mount also breaks the PATH-001
#     to the token.
# runner -> token and runner -> PII as in vulnerable (the token read's cut
# now also breaks the db path).
DB_30 = f"k8s:{PROD}/payments/Secret/db"
E["30_sa_token_secret/secret_through_token"] = {
    "derived_from": "review of #10: a tie between deleting the legacy Secret and the RBAC read", "findings": [
        floored(token_read(360, "medium", also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII},
                                                      {"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": DB_30}])),
        token_to_pii(), api_to_pii(also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII}]),
        # Item 26: through scanner (cluster-admin): 291 -> 450, high.
        floored(path_finding("DARB-PATH-002", RUNNER, DB_30, [f"RUNS_AS[k8s-token] {SA_RUNNER}", f"CAN_READ_PLAINTEXT {TOKEN_30}",
                                                             f"CAN_ESCALATE {SA_SCANNER}", f"CAN_READ_PLAINTEXT {DB_30}"],
                             291, "medium", [MOUNT_30], [READ_TOKEN_30], defaults=[AUTOMOUNT_DEFAULT],
                             fix=[step(MOUNT_30, "workload", "revoke", 5)], other_side=[],
                             alternative_detail=[step(READ_TOKEN_30, "rbac", "revoke", 5)],
                             also_fixes=[{"rule": "DARB-PATH-001", "entry": RUNNER, "jewel": TOKEN_30}]))] + POSTURE_30}

# 31 - RBAC bind and escalate (item 22; written by hand before the engine
# changed). The cluster of scenario 30 without kube-system: ci/runner (not
# exposed: 400, token mounted by default) and payments/api (400, token not
# mounted, IRSA payments-api reading the SSE-KMS PII bucket). runner's own
# RBAC lets it make itself an admin (Kubernetes › Using RBAC Authorization
# › Privilege escalation prevention: a binding to a role whose
# permissions one lacks needs bind on the role; a role with permissions
# one lacks needs escalate):
#   bind: bind on clusterroles (every name, or cluster-admin) and create
#     on clusterrolebindings (a cluster-wide grant) or rolebindings (its
#     namespace): it binds cluster-admin to itself;
#   escalate: escalate and update on its own role's kind: it rewrites the
#     role to anything.
# Either way: CAN_ESCALATE[rbac-bind|rbac-escalate] runner -> "runner,
# admin of the scope" (a synthetic subject keeping runner's identity), whose
# every-verb RBAC creates pods as payments/api (CAN_ESCALATE[rbac]). A
# grant already granting everything (cluster-admin) gains nothing: no
# synthetic subject (so scenario 30 does not change).
#   runner -> PII (PATH-002): RUNS_AS[k8s-token] runner, CAN_ESCALATE
#     runner (admin), CAN_ESCALATE payments/api, ASSUMES payments-api,
#     CAN_READ_PLAINTEXT PII: 5 edges, path factor 656; entry 400 x 656 =
#     262; impact pii 900 x blast 1000 (PII is the one classified jewel;
#     there is no Secret) = 900; 262 x 900 = 235, low. Cut: the decrypt, as
#     scenario 30 (identity, narrow, 1; the read, the alternative); it also
#     breaks api's own path. The escalation's own side (rbac, revoke, 5)
#     and the token mount (5) are dearer.
#   api -> PII (PATH-001): 291, medium, as scenario 30, also fixed by
#     runner's cut.
# Posture as scenario 30: POST-004 on runner (350, medium), POST-007 in ci
# and payments (245, low).
RUNNER_ADMIN_PATH = [f"RUNS_AS[k8s-token] {SA_RUNNER}", f"CAN_ESCALATE {SA_RUNNER}", f"CAN_ESCALATE {SA_API}",
                     f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"]


def runner_admin_to_pii(confirmed=True, undecided=None, cluster=True, path=None, score=235, severity="low"):
    # Item 26: runner escalated to an admin of the cluster takes it over:
    # 235 -> 450, high, whatever the status (bind_named, unconfirmed, too).
    # An admin of one namespace (namespace_bind) is not an administrator:
    # 235, low, unchanged.
    cut, alt = decrypt_cut(ROLE, PII_KEY, PII)
    f = path_finding("DARB-PATH-002", RUNNER, PII, path or RUNNER_ADMIN_PATH, score, severity, cut, alt,
                     confirmed=confirmed, confidence="high" if confirmed else "low", undecided=undecided,
                     defaults=PII_DEFAULTS_30, also_fixes=[{"rule": "DARB-PATH-001", "entry": API, "jewel": PII}],
                     **pii_decrypt_fixes(cut, alt))
    return floored(f) if cluster else f


POSTURE_31 = [posture("DARB-POST-004", RUNNER, 350, "medium", [AUTOMOUNT_DEFAULT]), no_default_deny(NS_CI), no_default_deny(NS_PAYMENTS)]
API_ALSO_31 = api_to_pii(also_fixes=[{"rule": "DARB-PATH-002", "entry": RUNNER, "jewel": PII}])
ESCALATES_31 = [runner_admin_to_pii(), API_ALSO_31] + POSTURE_31
NAMESPACE_ADMIN_31 = [runner_admin_to_pii(cluster=False), API_ALSO_31] + POSTURE_31
NO_ESCALATION_31 = {"findings": [api_to_pii()] + POSTURE_31, "absent": [{"rule": "DARB-PATH-002", "jewel": PII}]}
# vulnerable: ClusterRole rbac-binder (bind on clusterroles, create on
# clusterrolebindings), bound to runner by a ClusterRoleBinding.
E["31_rbac_bind_escalate/vulnerable"] = {"derived_from": "item 22: bind cluster-admin through bind and a ClusterRoleBinding",
                                         "findings": ESCALATES_31}
# fixed: bind only on the ClusterRole view (resourceNames: [view]), which
# reads no Secret and creates nothing: no escalation, no path from runner.
E["31_rbac_bind_escalate/fixed"] = {"derived_from": "item 22 fixed: bind limited to view", **NO_ESCALATION_31}
# namespace_bind: the same bind with create on rolebindings, bound by a
# RoleBinding in payments: runner binds cluster-admin in payments (a
# RoleBinding to a ClusterRole grants it in that namespace): an admin of
# payments, which creates pods as payments/api: the same path and score.
E["31_rbac_bind_escalate/namespace_bind"] = {"derived_from": "item 22: bind in the namespace of the target account",
                                             "findings": NAMESPACE_ADMIN_31}
# namespace_to_admin (item 26): the same RoleBinding, in kube-system, where
# scanner is bound to cluster-admin (a ClusterRoleBinding; no workload, no
# token Secret). runner becomes an admin of kube-system only (no floor
# there), creates a pod as scanner (CAN_ESCALATE[rbac]), and scanner, an
# administrator, creates one as payments/api: RUNS_AS[k8s-token],
# CAN_ESCALATE runner (admin of kube-system), CAN_ESCALATE scanner,
# CAN_ESCALATE payments/api, ASSUMES, CAN_READ_PLAINTEXT: 6 edges (590);
# 400 x 590 = 236; x pii 900 = 212, low; the path passes scanner: 450,
# high. Cut and posture as namespace_bind (kube-system runs no workload:
# no POST-007 there).
E["31_rbac_bind_escalate/namespace_to_admin"] = {
    "derived_from": "item 26: a namespace admin whose path reaches a cluster-admin",
    "findings": [runner_admin_to_pii(path=[f"RUNS_AS[k8s-token] {SA_RUNNER}", f"CAN_ESCALATE {SA_RUNNER}", f"CAN_ESCALATE {SA_SCANNER}",
                                          f"CAN_ESCALATE {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                                    score=212, severity="low"), API_ALSO_31] + POSTURE_31}
# other_namespace: the same RoleBinding in tools, where no service account
# lives: an admin of tools reaches nothing.
E["31_rbac_bind_escalate/other_namespace"] = {"derived_from": "item 22: bind in another namespace", **NO_ESCALATION_31}
# group_grant: rbac-binder is bound to the group system:serviceaccounts:ci,
# of which runner is a member: the same escalation from runner.
E["31_rbac_bind_escalate/group_grant"] = {"derived_from": "item 22: bind through system:serviceaccounts:<ns>",
                                          "findings": ESCALATES_31}
# escalate: ClusterRole role-editor (escalate and update on clusterroles,
# every name), bound to runner cluster-wide: runner rewrites role-editor:
# an admin of the cluster: the same path and score.
E["31_rbac_bind_escalate/escalate"] = {"derived_from": "item 22: escalate and update on its own ClusterRole",
                                       "findings": ESCALATES_31}
# escalate_other_role: escalate and update only on the ClusterRole
# other-role (resourceNames), not runner's own role-editor: it cannot grant
# itself anything: no escalation.
E["31_rbac_bind_escalate/escalate_other_role"] = {"derived_from": "item 22: escalate on another role only", **NO_ESCALATION_31}
# bind_named: bind only on the ClusterRole deployer (resourceNames), whose
# rules the input does not model: the escalation is UNKNOWN at its worst
# case, an admin: the path is unconfirmed, confidence low, at 235; undecided
# names the role. The cut is the decrypt, as above.
E["31_rbac_bind_escalate/bind_named"] = {
    "derived_from": "item 22: bind on a named role whose rules are not modelled",
    "findings": [runner_admin_to_pii(confirmed=False,
                                     undecided=["the rules of the ClusterRoles it may bind (deployer) are not modelled"]),
                 API_ALSO_31] + POSTURE_31}

# 32 - tag values mapped to classes (item 7; written by hand before the
# engine changed). The real-account test classified a Confidential bucket
# at 680 and a Restricted-PII one at 583: the tag value was the class, and
# "restricted-pii" is no known class, so it took the default weight (600)
# below confidential (700). A value now maps to a known class by
# normalised containment (SCORING.md 1.2): split into tokens (case, "-",
# "_", camelCase); pii, pci, phi match a whole token, longer words a token
# or a substring; the heaviest class wins ("Restricted-PII" holds pii and
# "restricted", which maps to confidential: pii). tag_values stays the list
# of values that classify; a listed value is mapped the same way.
# Snapshot of account 111122223333: the IAM user reports (credential-leak,
# 700) reads two SSE-S3 buckets with explicit inline grants (revoke,
# identity, 3 each): example-customers (DataClass=Restricted-PII) and
# example-orders (DataClass=Confidential). reports reaches two classified
# jewels: blast 1000 + 100 x floor(log2 2) = 1100. Direct reads, 1 edge
# (HOLDS_KEY is no hop): likelihood 700.
#   customers: pii 900 x 1100 = 990; 700 x 990 = 693, high.
#   orders: confidential 700 x 1100 = 770; 700 x 770 = 539, high.
# Before item 7: 600 x 1100 = 660 -> 462 for the PII bucket, below the
# Confidential one's 539. Each cut: the read (revoke, 3); the alternative,
# reports's key (9). A note lists each value mapped to another class.
CUSTOMERS_32 = "arn:aws:s3:::example-customers"
ORDERS_32 = "arn:aws:s3:::example-orders"


def direct_read_32(jewel, score, severity):
    read = f"CAN_READ {REPORTS} -> {jewel}"
    return path_finding("DARB-PATH-001", REPORTS, jewel, [f"HOLDS_KEY {REPORTS}", f"CAN_READ_PLAINTEXT {jewel}"], score, severity,
                        [read], [holds_key(REPORTS)], fix=[step(read, "identity", "revoke", 3)], other_side=[],
                        alternative_detail=[key_step(REPORTS)])


# (Corrected after the first run: the note first also listed
# "DataClass=Confidential -> confidential"; that value is its class, only
# capitalised, so by the rule above it maps to no other class and is not
# listed.)
MAPPED_NOTE_32 = {"subject": "Tag values mapped to classes", "contains": ["DataClass=Restricted-PII -> pii"]}
# vulnerable: darb.yaml lists the values as a real configuration would
# (tag_values: [Restricted-PII, Confidential]).
E["32_tag_value_classes/vulnerable"] = {
    "derived_from": "item 7: Restricted-PII outranks Confidential",
    "findings": [direct_read_32(CUSTOMERS_32, 693, "high"), direct_read_32(ORDERS_32, 539, "high")],
    "notes": [MAPPED_NOTE_32]}
# default_values: the default tag_values (pii, pci, phi, secret). Restricted-
# PII maps to pii, which is listed: pii. Confidential maps to confidential,
# which is not listed: orders is not classified by its tag and is an
# unclassified data store (400), which does not count in the blast radius.
# Blast 1000: customers 900 x 1000 = 900; 700 x 900 = 630, high; orders
# 400 x 1000 = 400; 700 x 400 = 280, medium. Notes: the mapping of
# Restricted-PII, and orders unclassified.
E["32_tag_value_classes/default_values"] = {
    "derived_from": "item 7: the default tag_values map Restricted-PII to pii",
    "findings": [direct_read_32(CUSTOMERS_32, 630, "high"), direct_read_32(ORDERS_32, 280, "medium")],
    "notes": [{"subject": "Tag values mapped to classes", "contains": ["DataClass=Restricted-PII -> pii"]},
              unclassified_note(ORDERS_32)]}
# Review of #16: containment only raises a classification, never lowers it
# (SCORING.md 1.2). public (100) is below unclassified (400), and internal
# (400) gives it no weight: these two match only a whole value from a short
# explicit list (public, public data; internal, internal only, internal
# use), never a token or a substring, so no negation or compound can lower
# a store. The heavier classes still match by containment: a negation
# before one (Non-PII) does not lower either; of unclassified and the class
# itself the heavier is kept, the class. Each variant: one bucket,
# example-data, tagged DataClass=<value>, read by reports (700, one edge,
# revoke 3, the key the alternative); tag_values: [pii, public], so the
# exact "Public" classifies. Blast 1000 (one classified jewel at most;
# unclassified ones do not count).
#   non_public (NonPublic), not_public (Not-Public), public_assets
#   (Public-Assets): no class; not listed: unclassified, 400; 700 x 400 =
#   280, medium; the unclassified note names the bucket.
#   public_exact (Public): public, 100; 700 x 100 = 70, info.
#   non_pii (Non-PII): pii, 900; 700 x 900 = 630, high; the note lists
#   "DataClass=Non-PII -> pii".
DATA_32 = "arn:aws:s3:::example-data"
for name, value in (("non_public", "NonPublic"), ("not_public", "Not-Public"), ("public_assets", "Public-Assets")):
    E[f"32_tag_value_classes/{name}"] = {"derived_from": f"review of #16: {value} never lowers a store below unclassified",
                                         "findings": [direct_read_32(DATA_32, 280, "medium")], "notes": [unclassified_note(DATA_32)]}
E["32_tag_value_classes/public_exact"] = {"derived_from": "review of #16: the whole value Public is public",
                                          "findings": [direct_read_32(DATA_32, 70, "info")]}
E["32_tag_value_classes/non_pii"] = {"derived_from": "review of #16: a negation before a heavier class does not lower it",
                                     "findings": [direct_read_32(DATA_32, 630, "high")],
                                     "notes": [{"subject": "Tag values mapped to classes", "contains": ["DataClass=Non-PII -> pii"]}]}

# 33 - likely-intended access (item 9; written by hand before the engine
# changed). The real-account test proposed removing a role's access to the
# key even though the bucket policy and the key policy named it. A bucket
# policy Allow naming a principal by its exact ARN (not "*", not an
# account) with an action covering s3:GetObject on the objects marks the
# pair (principal, bucket) likely intended: its derived read and the edges
# under it are not cut, as for declared intended access; the finding names
# the pair and the darb.yaml declaration that would confirm it (the
# workloads whose own role the principal is). Scenario 1's inputs plus
# aws_s3_bucket_policy.customer_pii.
# vulnerable: the bucket policy names payments-api. api -> PII as scenario
# 1 (729, critical), but the read is no longer cut: the fix is the route
# into payments-api, the IRSA trust (:sub exact: revoke, trust, 7), no
# other side. Declaring api's access confirms it.
# Review of #17: the likely read is dear, not uncuttable (+90 on each side
# of its underlying edges, see 27). The read itself has no side: in one
# account the role's identity policy and the bucket policy each grant it,
# so neither change alone breaks it. The decrypt does: the role's broad
# kms:Decrypt (identity, narrow, 1 + 90 = 91) or the default key policy
# (resource, narrow, 2 + 90 = 92). The cut stays the trust (7); the
# alternative is the decrypt, 91.
TRUST_33 = f"ASSUMES {SA_API} -> {ROLE}"
DEC_33 = f"CAN_DECRYPT[for {PII}] {ROLE} -> {PII_KEY}"
READ_33 = f"CAN_READ {ROLE} -> {PII}"
E["33_likely_intended/vulnerable"] = {
    "derived_from": "item 9: a bucket policy names the role by its exact ARN", "findings": [
        path_finding("DARB-PATH-001", API, PII, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                     729, "critical", [TRUST_33], [DEC_33], defaults=IRSA_DEFAULTS,
                     fix=[step(TRUST_33, "trust", "revoke", 7)], other_side=[],
                     alternative_detail=[step(DEC_33, "identity", "narrow", 91)],
                     likely_intended=[{"principal": ROLE, "resource": PII, "declare": [API], "cut": False}]),
        no_default_deny(NS_PAYMENTS), broad_grant(ROLE)]}
# route_uncuttable (review of #17): the same, with the trust declared
# uncuttable (remediation.uncuttable_edges: ASSUMES api's account ->
# payments-api). The route into the role is then RUNS_AS (100) only; the
# likely read is cheaper: its decrypt, identity, narrow, 91 (other side:
# the key policy, 92). No alternative (RUNS_AS is never one). The cut takes
# the pair: the finding says so (cut: true), with the note that this
# removes access the bucket policy grants explicitly. Never "no fix".
# Item 32 (approved by the user): the read itself is no longer uncuttable.
# In one account the role's policy and the bucket policy each grant it, so
# neither change alone breaks it, but both together do: one side of two
# parts, priced at their sum, reported as two steps. It is the alternative
# sharing no edge with the decrypt: the role's explicit statement,
# identity, revoke, 3 + 90 (the likely surcharge, carried by the first
# step) = 93, and the bucket policy naming the role, resource, revoke, 4:
# 97 in all. Nothing is uncuttable any more.
E["33_likely_intended/route_uncuttable"] = {
    "derived_from": "review of #17: no other cut than the likely read", "findings": [
        path_finding("DARB-PATH-001", API, PII, [f"RUNS_AS {SA_API}", f"ASSUMES {ROLE}", f"CAN_READ_PLAINTEXT {PII}"],
                     729, "critical", [DEC_33], [READ_33], defaults=IRSA_DEFAULTS,
                     fix=[step(DEC_33, "identity", "narrow", 91)], other_side=[step(DEC_33, "resource", "narrow", 92)],
                     alternative_detail=[step(READ_33, "identity", "revoke", 93), step(READ_33, "resource", "revoke", 4)],
                     likely_intended=[{"principal": ROLE, "resource": PII, "declare": [API], "cut": True}]),
        no_default_deny(NS_PAYMENTS), broad_grant(ROLE)]}
# declared: the same, with api's read declared (intended_access api,
# s3:GetObject, PII/*): the access through api's own role is not reported
# (DESIGN.md 9.1); the declaration is verified.
E["33_likely_intended/declared"] = {
    "derived_from": "item 9: the likely-intended access declared", "findings": [no_default_deny(NS_PAYMENTS), broad_grant(ROLE)],
    "absent": ABSENT_PII,
    "intended_access": [{"principal": API, "action": "s3:GetObject", "resource": f"{PII}/*", "status": "verified"}]}
# other_role: the bucket policy names role/auditor, not on the path: the
# pair (payments-api, PII) is not marked; scenario 1's finding and cut.
E["33_likely_intended/other_role"] = {"derived_from": "item 9: the bucket policy names another role",
                                      "findings": [classic(), no_default_deny(NS_PAYMENTS), broad_grant(ROLE)]}

# 34 - shortest paths first (item 32; written by hand before the engine
# changed). The live test found the path listing filled its cap of 100
# with escalations, which come first in edge order (CAN_ESCALATE <
# CAN_READ_PLAINTEXT), so a user's direct read was never listed: no
# PATH-001, and a long escalation path scored the finding. The listing now
# finds the shortest paths first (by edge count), so at the cap the longest
# are dropped; the cut was, and is, computed on every state the entry
# reaches, not on the listed paths.
# vulnerable: snapshot of 111122223333, PII bucket SSE-S3. ci (active key:
# credential-leak, 700) reads the bucket (inline s3:GetObject on its
# objects: explicit, revoke, identity, 3) and may iam:CreateAccessKey on
# "*"; admin1..3 have no key (no entries; fewer than two keys, so ci can
# mint one) and an inline Allow "*" on "*"; reader01..12 trust the
# account root and read the bucket. Paths from ci: the direct read (2
# edges), and through each admin (its own read, every reader it can assume,
# its own policies rewritten, the other admins' keys): more than 100, so the
# pair is truncated, a paths-truncated gap.
#   PATH-001 ci -> PII: HOLDS_KEY ci, CAN_READ_PLAINTEXT PII: no hop for the
#   key: 700 x 1000 = 700; pii 900 x blast 1000 = 900; 630, high. ci
#   reaches the bucket directly, so its escalations are dominated and
#   merged into this cut. The network: the read (3) plus the three
#   CreateAccessKey edges (the one "*" statement, broad: narrow, identity,
#   2 each, into three heads) = 9, below ci's key (9 and the tie loss): the
#   read and the three escalations; the one CreateAccessKey change is
#   priced once: cut cost 3 + 2 = 5. Steps sorted by edge: the three
#   escalations (2 each), then the read (3). The alternative sharing no
#   edge: ci's key (9); after the admins every cut is dearer (each admin's
#   read, 12 assumes, its rewrites). (Twelve readers, not the first draft's
#   forty: enough to pass the cap, and the builder's cost grows with admins
#   times roles, item 25.) The path shown is the direct one, two
#   edges; no worst case (the escalations are hidden in this finding).
#   DARB-POST-008 on each admin (Allow "*" on "*", reached from ci through
#   its key creation): 600, high. Exit 1.
ADMINS_34 = [f"arn:aws:iam::{ACCT}:user/admin{i}" for i in (1, 2, 3)]
CI_READ_34 = f"CAN_READ {CI} -> {PII}"
MINT_34 = [f"CAN_ESCALATE[iam:create-access-key] {CI} -> {a}" for a in ADMINS_34]
E["34_shortest_paths/vulnerable"] = {
    "derived_from": "item 32: a direct read beside escalations that overflow the path cap", "exit_code": 1,
    "findings": [
        path_finding("DARB-PATH-001", CI, PII, [f"HOLDS_KEY {CI}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high",
                     sorted(MINT_34 + [CI_READ_34]), [holds_key(CI)],
                     # Item 43 (approved): the CreateAccessKey change is
                     # one step at 2 naming the three escalations; the
                     # steps sum to the cut, 5 (they summed to 9).
                     fix=[step(MINT_34[0], "identity", "narrow", 2, edges=MINT_34), step(CI_READ_34, "identity", "revoke", 3)],
                     other_side=[], alternative_detail=[key_step(CI)])]
    + [broad_grant(a) for a in ADMINS_34],
    # (Corrected after the first run: the gap's contains first named the
    # entry too, but the entry and jewel are the gap's address; the detail
    # holds the caps and how to raise them, which the check reads.)
    # Item 36 (approved): a truncated listing hides no finding (the pairs
    # come from reachability, the cut covers the whole graph and is
    # verified, the shortest path is listed), so it is a note on the pair,
    # not a gap: no tolerance, no exit 3. The finding itself lists one
    # path (the 100 cut off are dominated escalations it does not show):
    # it is not marked truncated (checked by TestTruncationIsPerFinding).
    "notes": [{"subject": f"{CI}#access-keys -> {PII}", "contains": ["stopped at 100 paths or 10 edges", "paths.max_per_pair", "no finding is hidden"]}],
    "gaps_absent": ["stopped at 100 paths"]}
# k8s_escalate: the cluster of scenario 30's kube-system (scanner bound to
# cluster-admin, its legacy token Secret classified secret) with ci/runner
# (400, token mounted by default) whose ClusterRole role-editor allows
# escalate and update on clusterroles (scenario 31: an admin of the
# cluster), and five service accounts tools/ctl1..5 that may create pods
# in every namespace (no workloads: no entries). From the admin every
# controller chain leads to the Secret (each controller creates a pod that
# mounts it), more than 100 paths: truncated. The shortest: RUNS_AS[k8s-
# token] runner, CAN_ESCALATE runner (admin), CAN_READ_PLAINTEXT token: 3
# edges (810): 400 x 810 = 324; secret 1000 x blast 1000; 324, medium (the
# live case listed an 8-edge path). PATH-002. Cut: the token mount
# (workload, revoke, 5) ties with the escalation's RBAC rule (rbac, revoke,
# 5) and is closer to the entry (scenario 30's 5-5 tie); the alternative
# is the escalation. POST-004 on runner (350, medium) and POST-007 in ci.
ESCALATE_34 = f"CAN_ESCALATE[rbac-escalate] {SA_RUNNER} -> {SA_RUNNER}"
E["34_shortest_paths/k8s_escalate"] = {
    "derived_from": "item 32: an escalated subject reads the token in 3 edges, past 100 longer paths",
    "findings": [
        # Item 26: runner escalated to an admin of the cluster (and the
        # token is a cluster-admin's): 324 -> 450, high.
        floored(path_finding("DARB-PATH-002", RUNNER, TOKEN_30,
                             [f"RUNS_AS[k8s-token] {SA_RUNNER}", f"CAN_ESCALATE {SA_RUNNER}", f"CAN_READ_PLAINTEXT {TOKEN_30}"],
                             324, "medium", [MOUNT_30], [ESCALATE_34], defaults=[AUTOMOUNT_DEFAULT],
                             fix=[step(MOUNT_30, "workload", "revoke", 5)], other_side=[],
                             alternative_detail=[step(ESCALATE_34, "rbac", "revoke", 5)])),
        posture("DARB-POST-004", RUNNER, 350, "medium", [AUTOMOUNT_DEFAULT]), no_default_deny(NS_CI)],
    # Item 36: a note on the pair, not a gap (as vulnerable).
    "notes": [{"subject": f"{RUNNER} -> {TOKEN_30}", "contains": ["stopped at 100 paths or 10 edges", "paths.max_per_pair", "no finding is hidden"]}],
    "gaps_absent": ["stopped at 100 paths"]}

# 35 - item 30: scenario 8's manifests split by kind into k8s/workloads/,
# k8s/service-accounts/ and k8s/rbac/, read as `darb scan <dir>` reads
# them (auto-detection finds three directories, none named for a cluster).
# They are one cluster's manifests: every reference resolves across the
# three, so the findings are scenario 8's, edge for edge and score for
# score, and no "is not in the input" gap is left. Before item 30 each
# directory was normalized alone: the Deployments named service accounts
# in another directory, and the RoleBinding a subject in another.
# Correction (first run, before the fix): the path findings were not lost.
# What was lost is the token mount: ci's service account was not in the
# workloads' input, so its automount default was unknown. DARB-PATH-002
# was unconfirmed (low confidence, 234, low) and DARB-POST-004 missing.
E["35_k8s_split_tree/vulnerable"] = {"derived_from": "item 30: scenario 8 vulnerable, split by kind",
                                     "findings": E["08_rbac_create_pods/vulnerable"]["findings"]}
E["35_k8s_split_tree/fixed"] = {"derived_from": "item 30: scenario 8 fixed, split by kind",
                                "findings": E["08_rbac_create_pods/fixed"]["findings"],
                                "absent": E["08_rbac_create_pods/fixed"]["absent"]}

# 36 - item 17: scenario 8 plus what `kubectl get -o yaml` exports next to
# the Deployment ci-runner: its ReplicaSet (controller owner: the
# Deployment) and a Pod of that ReplicaSet (controller owner: the
# ReplicaSet, by name and UID). Both are attributed to their top owner in
# the input, the Deployment, whose template is analysed (as a live scan
# skips them, DESIGN.md "Owned objects"). So they are no entries of their
# own: the findings are scenario 8's, with no second or third
# DARB-PATH-002 and no duplicate DARB-POST-004 for the ReplicaSet or the
# Pod. Before item 17 each was a workload, an entry with the path and the
# posture finding of ci-runner.
E["36_owned_pods/vulnerable"] = {"derived_from": "item 17: scenario 8 vulnerable plus an owned ReplicaSet and Pod",
                                 "findings": E["08_rbac_create_pods/vulnerable"]["findings"]}
E["36_owned_pods/fixed"] = {"derived_from": "item 17: scenario 8 fixed plus an owned ReplicaSet and Pod",
                            "findings": E["08_rbac_create_pods/fixed"]["findings"],
                            "absent": E["08_rbac_create_pods/fixed"]["absent"]}

# 37 - item 12: who S3 Block Public Access really stops (S3 User Guide ›
# Blocking public access to your Amazon S3 storage). Terraform only, one
# untagged bucket acme-press-kit, crown_jewels.unclassified: ignore, so it
# is no jewel: no path finding, no DARB-POST-005. The anonymous caller gets
# a CAN_READ edge to every bucket it can really read, jewel or not, and
# DARB-POST-008 counts it as a reacher only through that edge.
#  - RestrictPublicBuckets (not BlockPublicPolicy, which only rejects a new
#    public policy) keeps a public policy from the anonymous caller; the
#    stricter of bucket and account applies.
#  - A policy is public unless every Allow is limited to fixed values of
#    the keys AWS lists (a fixed aws:SourceIp makes it non-public), and
#    RestrictPublicBuckets applies only to a public policy.
#  - DARB-POST-010: the account's Block Public Access is entirely off
#    (base medium 350); high (600) when a bucket of the account has a
#    public policy that RestrictPublicBuckets does not stop, or a public
#    ACL (AllUsers, AuthenticatedUsers) with ACLs enabled that
#    IgnorePublicAcls does not ignore. Its resource is the account,
#    named by its root ARN (DESIGN.md 8.1). Confidence high: x 1000.
# DARB-POST-008 (Principal "*", s3:GetObject, no condition): high 600 when
# the anonymous edge exists (reachable_from: [anonymous]), else medium 350.
# A bucket ACL's READ only lists the objects: no read edge (the object ACL
# gap stays a coverage gap).
PRESS = "arn:aws:s3:::acme-press-kit"
ACCOUNT_37 = "arn:aws:iam::111122223333:root"
E["37_public_access/vulnerable"] = {"derived_from": "item 12: BlockPublicPolicy on, RestrictPublicBuckets off, public policy", "findings": [
    posture("DARB-POST-008", PRESS, 600, "high"),
    posture("DARB-POST-010", ACCOUNT_37, 600, "high")]}
E["37_public_access/restricted"] = {"derived_from": "item 12: RestrictPublicBuckets on for the bucket", "findings": [
    posture("DARB-POST-008", PRESS, 350, "medium"),
    posture("DARB-POST-010", ACCOUNT_37, 350, "medium")]}
E["37_public_access/account_restricts"] = {"derived_from": "item 12: RestrictPublicBuckets on for the account only", "findings": [
    posture("DARB-POST-008", PRESS, 350, "medium")],
    "absent": [{"rule": "DARB-POST-010", "resource": ACCOUNT_37}]}
# source_ip: the statement has a condition other than an organization or
# account key, so it is no broad grant (no DARB-POST-008); the bucket is
# not exposed (non-public policy), so DARB-POST-010 stays medium.
E["37_public_access/source_ip"] = {"derived_from": "item 12: fixed aws:SourceIp, not public", "findings": [
    posture("DARB-POST-010", ACCOUNT_37, 350, "medium")],
    "absent": [{"rule": "DARB-POST-008", "resource": PRESS}]}
E["37_public_access/public_acl"] = {"derived_from": "item 12: public-read bucket ACL, ACLs enabled", "findings": [
    posture("DARB-POST-010", ACCOUNT_37, 600, "high")]}
E["37_public_access/acl_ignored"] = {"derived_from": "item 12: public-read bucket ACL, IgnorePublicAcls on", "findings": [
    posture("DARB-POST-010", ACCOUNT_37, 350, "medium")]}

# 38 - item 39: a grant on a prefix of the bucket's objects. The key of
# a read is the caller's to choose, so an Allow on bucket/orders/* reads the
# bucket's data (before: UNKNOWN, "the statement names only part of it").
# Snapshot of account 111122223333 (synthetic): analyst (an active key,
# credential-leak 700) holds one customer managed policy, analyst-read,
# with s3:GetObject on arn:aws:s3:::acme-customer-pii/orders/* (explicit:
# a narrow prefix of the bucket's objects). No other principal, no
# rewrite. The bucket is pii (DataClass tag), Block Public Access on.
#   prefix_read: SSE-S3, no bucket policy. analyst -> PII (PATH-001):
#   HOLDS_KEY, CAN_READ_PLAINTEXT: 700 x 1000 = 700; x pii 900 = 630,
#   high, confirmed (the attacker names orders/<any key>). Cut: the read,
#   revoke, identity, 3 < the key (9), the alternative.
#   partial_deny: a bucket policy Denies s3:GetObject on orders/2024/* to
#   every principal. The attacker names orders/2025/x: the same finding.
#   whole_deny: the Deny covers bucket/*: every key under orders/ is
#   denied: no path.
#   kms_nested: SSE-KMS with a customer managed key (no Bucket Key; the
#   key policy delegates to the account only). analyst-read also allows
#   kms:Decrypt on that key under StringLike kms:EncryptionContext:aws:s3:arn
#   = bucket/orders/2025/*. The read and the decrypt share the key: the
#   attacker names orders/2025/x, which both allow: 630 confirmed. Cut:
#   the decrypt, on the key policy: its delegation to the account (kms:* on
#   "*") is broad, narrow, resource, 2; its other side the identity
#   statement naming the key (revoke, 3). The alternative sharing no edge:
#   the read (revoke, identity, 3).
#   (Corrected after the first run: I first wrote "the key policy only
#   delegates" and took the read at 3 with the key as the alternative; a
#   delegation is a broad grant narrowed at 2, as in every scenario whose
#   key policy delegates.)
#   kms_mismatch: the decrypt is allowed only under bucket/invoices/*: no
#   key under orders/ is also under invoices/: ciphertext only, no path.
#   bucket_key: the decrypt condition names bucket/orders/* as the read
#   does, but BucketKeyEnabled is true: S3 sends the bucket ARN as the
#   context, which no object prefix matches: no path.
#   object_tag: the read holds only under StringEquals
#   s3:ExistingObjectTag/visibility = public: a tag of the object darb does
#   not know: UNKNOWN stays. 630 unconfirmed (low), undecided names the key.
#   The read's identity side rests only on that unknown Allow: it is a
#   resolve step (cost 0, assume the tag in darb.yaml), so the cut is
#   pending resolution. (Corrected after the first run: I first wrote the
#   revoke at 3; Round 7 makes such a side a resolve.)
# None of the variants has a posture finding (no broad grant, rotation on).
ANALYST_38 = "arn:aws:iam::111122223333:user/analyst"
READ_38 = f"CAN_READ {ANALYST_38} -> {PII}"
ABSENT_38 = [{"rule": "DARB-PATH-001", "entry": ANALYST_38, "jewel": PII}]


def prefix_read_38(**kw):
    return path_finding("DARB-PATH-001", ANALYST_38, PII, [f"HOLDS_KEY {ANALYST_38}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high",
                        [READ_38], [holds_key(ANALYST_38)],
                        fix=[step(READ_38, "identity", "revoke", 3)], other_side=[],
                        alternative_detail=[key_step(ANALYST_38)], **kw)


for v in ("prefix_read", "partial_deny"):
    E[f"38_prefix_grant/{v}"] = {"derived_from": f"item 39: {v}: the attacker names a key under orders/", "exit_code": 1,
                                 "findings": [prefix_read_38()]}
for v in ("whole_deny", "kms_mismatch", "bucket_key"):
    E[f"38_prefix_grant/{v}"] = {"derived_from": f"item 39: {v}: no key is read in plaintext", "exit_code": 0,
                                 "findings": [], "absent": ABSENT_38}
DECRYPT_38 = f"CAN_DECRYPT[for {PII}] {ANALYST_38} -> arn:aws:kms:us-east-1:111122223333:key/38383838-3838-3838-3838-383838383838"
E["38_prefix_grant/kms_nested"] = {
    "derived_from": "item 39: kms_nested: the read and the decrypt share a key under orders/2025/", "exit_code": 1,
    "findings": [path_finding("DARB-PATH-001", ANALYST_38, PII, [f"HOLDS_KEY {ANALYST_38}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high",
                              [DECRYPT_38], [READ_38],
                              fix=[step(DECRYPT_38, "resource", "narrow", 2)], other_side=[step(DECRYPT_38, "identity", "revoke", 3)],
                              alternative_detail=[step(READ_38, "identity", "revoke", 3)])]}
E["38_prefix_grant/object_tag"] = {
    "derived_from": "item 39: an object tag condition stays UNKNOWN", "exit_code": 1,
    "findings": [path_finding("DARB-PATH-001", ANALYST_38, PII, [f"HOLDS_KEY {ANALYST_38}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high",
                              [READ_38], [holds_key(ANALYST_38)], confirmed=False, confidence="low",
                              undecided=["s3:ExistingObjectTag/visibility"],
                              fix=[step(READ_38, "identity", "resolve", 0,
                                        resolve='assume: {"s3:ExistingObjectTag/visibility": [...]} in darb.yaml')],
                              other_side=[], alternative_detail=[key_step(ANALYST_38)])]}

# 39 - item 40 (and the live case of item 37): a rewrite beside a direct
# read. Snapshot of account 111122223333 (synthetic). ci (an active key,
# credential-leak 700) holds one customer managed policy, ci-tools (one
# version, attached to ci only; no inline policy, group or boundary, no
# condition):
#   1. iam:AttachRolePolicy, iam:PutRolePolicy, iam:CreateAccessKey,
#      sts:AssumeRole on "*";
#   2. s3:GetObject, s3:PutObject, s3:PutBucketPolicy, s3:ListBucket on the
#      PII bucket (bucket and bucket/*) and on another bucket;
#   3. kms:Decrypt, kms:PutKeyPolicy, kms:DescribeKey on the PII key.
# The bucket has no policy, SSE-KMS with that key, Bucket Key on. The key
# policy delegates to the account (root, kms:*) and names ci itself for
# kms:Decrypt, kms:DescribeKey, kms:PutKeyPolicy. admin1 and admin2 hold
# AdministratorAccess and no active key. No role exists.
# Item 40: ci reads directly AND may rewrite the bucket and key policies.
# Before, the rewrite edge was built only when ci did not already read
# (canAlready), and a guard refused every fix of the direct read the
# rewrite survives: no policy cut existed, the key (9) was the only cut,
# and the alternative was empty (the live finding). Now the rewrite edge
# is always built when the Put* is granted; dominance hides its path, its
# edges enter the cut, and the guard is not needed for them.
#   ci -> PII (PATH-001): HOLDS_KEY, CAN_READ_PLAINTEXT: 1 counted edge;
#   700 x 1000 = 700; x pii 900 = 630, high.
#   Cut, three branches from ci:
#   - direct: the read (s3:GetObject in statement 2, explicit: revoke,
#     identity, 3; no bucket policy) or the decrypt (identity revoke 3 and
#     the key policy statement naming ci, revoke 4: each grants alone, one
#     side of two parts, 7): the read, 3;
#   - the rewrite (CAN_ESCALATE[rewrite-resource-policy], structural):
#     its read, cut where s3:PutBucketPolicy is granted (statement 2,
#     explicit: revoke, identity, 4; no bucket policy), or its decrypt,
#     where kms:PutKeyPolicy is (ci-tools and the key policy's named
#     statement, two parts, 8): the read, 4;
#   - CreateAccessKey to admin1 and admin2 (statement 1 on "*", broad:
#     narrow, identity, 2, one change for both); after an admin nothing
#     is cuttable.
#   3 + 4 + 2 = 9 = ci's key (9): the key loses ties (SCORING.md 4.3),
#   so the cut is the policies and the alternative the key. A minimal
#   cut needs PutBucketPolicy or PutKeyPolicy, not both: either stops the
#   rewritten plaintext read. The rewritten node keeps ci's identity, so
#   its read reads "CAN_READ ci -> PII" like the direct one: one
#   chokepoint, two steps.
# DARB-POST-008: ci (sts:AssumeRole on "*"; ci is an entry), admin1 and
# admin2 (every action on every resource, reached through ci): 600 each.
CI_39 = "arn:aws:iam::111122223333:user/ci"
ADMINS_39 = [f"arn:aws:iam::111122223333:user/admin{i}" for i in (1, 2)]
READ_39 = f"CAN_READ {CI_39} -> {PII}"
MINT_39 = [f"CAN_ESCALATE[iam:create-access-key] {CI_39} -> {a}" for a in ADMINS_39]
# (Corrected after the first run: the cut is not the read. The direct read
# and the rewritten one are in two phases of the search (before and after
# the rewrite, an escalation), so their shared statement is two arcs of
# the network, 3 + 4: the read branch costs 7 with the admins' 2, 9. The
# key policy is cheaper: the direct decrypt, narrowing it (the account
# root's kms:* and the statement naming ci: resource, narrow, 2), and the
# rewritten decrypt, revoking kms:PutKeyPolicy there (resource, revoke, 4:
# ci-tools' PutKeyPolicy needs the root's delegation, which the narrowing
# removes): 2 + 4 + 2 = 8 < the key, 9, the alternative. Without the
# decrypt and the key policy rewrite, rewriting the bucket policy gives no
# plaintext: no PutBucketPolicy step is needed.)
# (Corrected again, item 42, approved: the correction above described the
# network, not the cheapest cut. Revoking statement 2 ("Buckets") is one
# change: it removes s3:GetObject and s3:PutBucketPolicy together, so it
# breaks the direct read (3) and the rewritten read (4), priced once at the
# dearest, 4; with no read there is no plaintext, so no key policy step is
# needed. Cut: Buckets 4 + the CreateAccessKey narrow 2 (one step naming
# both admins) = 6 < 8 < the key, 9, the alternative. Minimal: without
# Buckets the direct read and decrypt remain, without the narrow an admin
# reads. The revoke removes the PutBucketPolicy itself: its requirement is
# met by the step, none is shown. The steps sum to the cut, 6.)
KEY_39 = "arn:aws:kms:us-east-1:111122223333:key/29292929-2929-2929-2929-292929292929"
DECRYPT_39 = f"CAN_DECRYPT[for {PII}] {CI_39} -> {KEY_39}"
E["39_rewrite_with_direct/vulnerable"] = {
    "derived_from": "item 40: a direct read beside PutBucketPolicy and PutKeyPolicy (the live case of item 37)", "exit_code": 1,
    "findings": [
        path_finding("DARB-PATH-001", CI_39, PII, [f"HOLDS_KEY {CI_39}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high",
                     sorted(MINT_39 + [READ_39]), [holds_key(CI_39)],
                     fix=[step(MINT_39[0], "identity", "narrow", 2, edges=MINT_39), step(READ_39, "identity", "revoke", 4)],
                     other_side=[], alternative_detail=[key_step(CI_39)]),
        broad_grant(CI_39)] + [broad_grant(a) for a in ADMINS_39]}
# read_alone: ci-tools grants only s3:GetObject and s3:PutBucketPolicy on
# the bucket; SSE-S3, no key, no admin. Removing the direct read alone is
# no cut: ci rewrites the bucket policy and reads again
# (TestRewriteSurvivesTheDirectCut). Cut: the read (3) and the rewritten
# read, where PutBucketPolicy is granted (4): 7 < the key (9), which is
# the alternative. (Item 43, approved: both are the revoke of the one
# statement, one change, one step at the dearest, 4: the cut was 4 and its
# steps summed to 7.)
E["39_rewrite_with_direct/read_alone"] = {
    "derived_from": "item 40: a direct read and PutBucketPolicy, nothing else", "exit_code": 1,
    "findings": [
        path_finding("DARB-PATH-001", CI_39, PII, [f"HOLDS_KEY {CI_39}", f"CAN_READ_PLAINTEXT {PII}"], 630, "high",
                     [READ_39], [holds_key(CI_39)],
                     fix=[step(READ_39, "identity", "revoke", 4)],
                     other_side=[], alternative_detail=[key_step(CI_39)])]}

# Fingerprints (DESIGN.md 5 "Stable IDs", 8 "Fingerprint", 8.1 "Posture
# finding identities"), written from the documents, not from the engine:
# a node ID is sha256("darb/v1" NUL kind NUL canonical identity); a path
# fingerprint sha256("darb/fingerprint/v1" NUL rule NUL major NUL entry ID
# NUL jewel ID), a posture one the same with the resource ID. Every rule of
# the catalog is at major version 1. The kind follows from the canonical
# identity's form (DESIGN.md 5).
def kind_of(identity):
    if identity == "anonymous":
        return "aws:anonymous"
    if identity.startswith("eks-nodegroup:"):
        return "aws:eks:nodegroup"
    if identity.startswith("k8s:"):
        if "//Namespace/" in identity:
            return "k8s:namespace"
        if "//Group/" in identity:
            return "k8s:group"
        if "//User/" in identity:
            return "k8s:user"
        if "/Secret/" in identity:
            return "k8s:secret"
        if "/ServiceAccount/" in identity:
            return "k8s:serviceaccount"
        return "k8s:workload"
    if identity.startswith("arn:aws:s3:::"):
        return "aws:s3:bucket"
    if identity.startswith("arn:aws:secretsmanager:"):
        return "aws:secretsmanager:secret"
    if identity.startswith("arn:aws:ssm:") and ":parameter/" in identity:
        return "aws:ssm:parameter"
    if ":role/" in identity:
        return "aws:iam:role"
    if ":user/" in identity:
        return "aws:iam:user"
    if identity.startswith("arn:aws:iam::") and identity.endswith(":root"):
        return "aws:iam:account-root"
    assert identity.startswith("arn:aws:kms:"), identity
    return "aws:kms:key"


def node_id(identity):
    return hashlib.sha256("\0".join(["darb/v1", kind_of(identity), identity]).encode()).hexdigest()


def fingerprint(f):
    ids = [node_id(f["resource"])] if "resource" in f else [node_id(f["entry"]), node_id(f["jewel"])]
    return hashlib.sha256("\0".join(["darb/fingerprint/v1", f["rule"], "1", *ids]).encode()).hexdigest()


def write(name, doc):
    out = {"format": "darb-expected/v1"}
    out.update(doc)
    out["findings"] = [{**f, "fingerprint": fingerprint(f)} for f in out.get("findings", [])]
    out.setdefault("absent", [])
    out.setdefault("intended_access", [])
    out.setdefault("no_edges", [])
    p = pathlib.Path(__file__).parent / name
    p.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")


# Catalog 2.4.0 (v0.5.0): administrator takeover and host namespaces, from
# reading the fixture files. Each is a posture rule, base high 600 x
# confidence high 1000 = 600, high (SCORING.md 2).
#  - DARB-POST-011: a workload with hostNetwork: true. Only 09's
#    node-monitor DaemonSet sets it (vulnerable); the fixed variant drops it.
#  - DARB-POST-012: a service account bound cluster-wide to every verb on
#    every resource. 30's kube-system/scanner (cluster-admin) in every
#    variant that keeps the binding; 31's namespace_to_admin and 34's
#    k8s_escalate bind the same account.
#  - DARB-POST-013: an IAM role or user allowing "*" on "*" with no
#    condition, Deny or boundary, that an entry reaches: 06's
#    analytics-admin (api chains into it), 29 admin_user's break-glass and
#    34/39's admin users (ci mints a key for them).
SCANNER = f"k8s:{PROD}/kube-system/ServiceAccount/scanner"
TAKEOVER = {
    "06_role_chain_cross_account/vulnerable": [posture("DARB-POST-013", "arn:aws:iam::444455556666:role/analytics-admin", 600, "high")],
    "09_hostnetwork_imds/vulnerable": [posture("DARB-POST-011", f"k8s:{PROD}/monitoring/DaemonSet/node-monitor", 600, "high")],
    "29_credential_leak/admin_user": [posture("DARB-POST-013", f"arn:aws:iam::{ACCT}:user/break-glass", 600, "high")],
    "34_shortest_paths/vulnerable": [posture("DARB-POST-013", f"arn:aws:iam::{ACCT}:user/admin{i}", 600, "high") for i in (1, 2, 3)],
    "39_rewrite_with_direct/vulnerable": [posture("DARB-POST-013", f"arn:aws:iam::{ACCT}:user/admin{i}", 600, "high") for i in (1, 2)],
}
for v in ["30_sa_token_secret/annotation_only", "30_sa_token_secret/explicit_internal", "30_sa_token_secret/other_namespace",
          "30_sa_token_secret/secret_through_token", "30_sa_token_secret/vulnerable", "31_rbac_bind_escalate/namespace_to_admin",
          "34_shortest_paths/k8s_escalate"]:
    TAKEOVER.setdefault(v, []).append(posture("DARB-POST-012", SCANNER, 600, "high"))
for v, fs in TAKEOVER.items():
    E[v]["findings"] = E[v]["findings"] + fs


# Catalog 2.4.0 (v0.5.0): data destruction. DARB-POST-014 reports a crown
# jewel that a principal an entry reaches may delete (s3:DeleteObject on
# bucket/*, secretsmanager:DeleteSecret, ssm:DeleteParameter), from reading
# each fixture's policies: base high 600 x confidence high = 600, high; an
# unknown grant is scored as the worst case, the same.
#  - 06: analytics-admin allows "*" on "*"; api chains into it.
#  - 19 unknown_managed_policy: payments-api holds the unknown managed
#    policy (an unknown allow of anything).
#  - 22 vulnerable and dominance: ops may write its own policy
#    (iam:PutRolePolicy), so ops with any permission deletes; app reaches it.
#  - 24 fixed: records-exporter only writes (s3:PutObject): no finding.
#  - 29: ci reaches an identity with any permission (admin_user's
#    break-glass, a policy it attaches or writes, an unknown managed policy,
#    a version it sets as default), the root key reads and writes all.
#  - 34 and 39: ci mints keys for the admin users and rewrites the readers.
DESTROY = {v: "arn:aws:s3:::acme-customer-pii" for v in [
    "06_role_chain_cross_account/vulnerable", "19_secrets_manager/unknown_managed_policy", "22_direct_and_escalation/dominance",
    "22_direct_and_escalation/vulnerable", "29_credential_leak/admin_user",
    "29_credential_leak/attach_user_policy", "29_credential_leak/put_group_policy", "29_credential_leak/rewrite_unknown_managed",
    "29_credential_leak/root_key", "29_credential_leak/version_room", "34_shortest_paths/vulnerable", "39_rewrite_with_direct/vulnerable"]}
DESTROY["06_role_chain_cross_account/vulnerable"] = "arn:aws:s3:::acme-analytics-warehouse"
DESTROY["19_secrets_manager/unknown_managed_policy"] = f"arn:aws:secretsmanager:us-east-1:{ACCT}:secret:prod/db-aaaaaa"
for v, jewel in DESTROY.items():
    E[v]["findings"] = E[v]["findings"] + [posture("DARB-POST-014", jewel, 600, "high")]
# 22 dominance: DARB-POST-014 is high, at --fail-on high: exit code 1 (a
# finding at the threshold comes before the ownership gap's 3).
E["22_direct_and_escalation/dominance"]["exit_code"] = 1


# 40 (catalog 2.4.0): IAM identities that are Kubernetes cluster
# administrators, from reading the fixture: deployer holds
# AmazonEKSClusterAdminPolicy with access_scope cluster (an access policy of
# every verb on every resource); oncall is mapped to system:masters in
# aws-auth. DARB-POST-015, base high 600 x confidence high = 600, high, one
# per role. No workload, no jewel: no path, no other rule. Exit code 1.
# fixed: AmazonEKSViewPolicy (get, list, watch) and a group no binding
# names: nothing, exit code 0.
E["40_iam_cluster_admin/vulnerable"] = {"derived_from": "catalog 2.4.0: IAM identities mapped to cluster-admin", "exit_code": 1, "findings": [
    posture("DARB-POST-015", f"arn:aws:iam::{ACCT}:role/deployer", 600, "high"),
    posture("DARB-POST-015", f"arn:aws:iam::{ACCT}:role/oncall", 600, "high")]}
E["40_iam_cluster_admin/fixed"] = {"derived_from": "catalog 2.4.0: a view access policy and an unbound group", "exit_code": 0, "findings": [],
                                   "absent": [{"rule": "DARB-POST-015", "resource": f"arn:aws:iam::{ACCT}:role/{r}"} for r in ("deployer", "oncall")]}

# Catalog 2.4.0: DARB-POST-017, an active access key older than 90 days at
# the credential report's GeneratedTime (AWS Security Hub IAM.3), read here
# from each snapshot's get-credential-report.json (access_key_N_active,
# access_key_N_last_rotated): base medium 350 x confidence high = 350,
# medium; one per user or root. The fixtures' keys were rotated in February
# to April 2026 and the reports generated on 2026-11-27: every active key is
# older than 90 days.
def old_keys(variant):
    import base64, csv, datetime, io
    out = []
    for rep in sorted((pathlib.Path(__file__).parent / variant).glob("snapshot/*/iam/get-credential-report.json")):
        doc = json.loads(rep.read_text(encoding="utf-8"))
        at = datetime.datetime.fromisoformat(doc["GeneratedTime"].replace("Z", "+00:00"))
        for row in csv.DictReader(io.StringIO(base64.b64decode(doc["Content"]).decode())):
            for n in ("1", "2"):
                rotated = row[f"access_key_{n}_last_rotated"]
                if row[f"access_key_{n}_active"] == "true" and rotated != "N/A" and \
                        (at - datetime.datetime.fromisoformat(rotated)).days > 90:
                    out.append(row["arn"])
                    break
    return sorted(set(out))


for v in sorted(E):
    for who in old_keys(v):
        E[v]["findings"] = E[v]["findings"] + [posture("DARB-POST-017", who, 350, "medium")]


# ---------------------------------------------------------------------------
# Catalog 2.5.0 (v0.6.0). Every score below is a posture score: base x
# confidence high 1000 (SCORING.md 2): critical 850, high 600, medium 350,
# low 150.
#
# Key management, TLS and the Restricted profile are read from each
# variant's normalized inventory golden (normalized*.golden.json, itself
# checked against the inputs by TestGolden), never from the rules engine,
# and from the variant's Kubernetes manifests.
FIXTURES = pathlib.Path(__file__).parent


def golden_of(variant, static=False):
    name = "normalized.static.golden.json" if static else "normalized.golden.json"
    return json.loads((FIXTURES / variant / name).read_text(encoding="utf-8"))


#  - DARB-POST-018: a classified S3 bucket, Secrets Manager secret or SSM
#    parameter encrypted with SSE-S3 (AES256) or an AWS managed key (aws:kms
#    with no key ARN): medium 350; not encrypted ("none"): high 600. The
#    S3 default (no encryption configuration) is listed in defaults_used.
#  - DARB-POST-019: a classified S3 bucket whose policies hold no Deny of
#    s3:GetObject when aws:SecureTransport is false: no fixture writes one,
#    so every classified bucket but one whose bucket policy is unknown (an
#    unresolved statement could be that Deny): medium 350.
DATA_KINDS = ("aws:s3:bucket", "aws:secretsmanager:secret", "aws:ssm:parameter")


def key_and_tls(variant, static=False):
    g = golden_of(variant, static)
    out = []
    for r in g["resources"]:
        cls = r.get("classification") or ""
        if not cls or cls == "unclassified" or r["kind"] not in DATA_KINDS:
            continue
        enc = r.get("encryption") or {}
        typ, key = enc.get("Type", ""), enc.get("KeyARN", "")
        if typ == "none":
            out.append(posture("DARB-POST-018", r["arn"], 600, "high"))
        elif typ == "AES256" or (typ.startswith("aws:kms") and not key):
            d = [x for x in r.get("defaulted") or [] if x == "s3.default-encryption"]
            out.append(posture("DARB-POST-018", r["arn"], 350, "medium", d))
        if r["kind"] == "aws:s3:bucket":
            unknown = any(p["target"] == r["arn"] and p["kind"] == "resource" and p.get("unresolved_statements", 0) > 0
                          for p in g["policies"])
            if not unknown:
                out.append(posture("DARB-POST-019", r["arn"], 350, "medium"))
    return out


#  - DARB-POST-026: each workload of the golden whose containers (init
#    first) leave a Restricted Pod Security Standard control unmet:
#    allowPrivilegeEscalation not false, runAsNonRoot not true (the
#    container's or the pod's), capabilities not dropping ALL, seccompProfile
#    not RuntimeDefault or Localhost (the container's or the pod's): low 150.
def manifests(variant):
    import yaml
    for f in sorted((FIXTURES / variant).rglob("*")):
        if f.suffix not in (".yaml", ".yml") or f.name == "darb.yaml":
            continue
        try:
            docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
        except yaml.YAMLError:
            continue  # a malformed file (16): the scan reports it as a gap, no workload
        for doc in docs:
            if isinstance(doc, dict):
                for o in (doc.get("items") if doc.get("kind", "").endswith("List") else [doc]) or []:
                    yield o


def pod_spec(o):
    spec = o.get("spec") or {}
    kind = o.get("kind")
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    return ((spec.get("template") or {}).get("spec")) or {}


def restricted_gaps(spec):
    pod = spec.get("securityContext") or {}
    gaps = False
    for c in (spec.get("initContainers") or []) + (spec.get("containers") or []):
        sc = c.get("securityContext") or {}
        non_root = sc.get("runAsNonRoot", pod.get("runAsNonRoot"))
        seccomp = (sc.get("seccompProfile") or pod.get("seccompProfile") or {}).get("type")
        drop = [str(x).upper() for x in ((sc.get("capabilities") or {}).get("drop") or [])]
        if sc.get("allowPrivilegeEscalation") is not False or non_root is not True or "ALL" not in drop or \
                seccomp not in ("RuntimeDefault", "Localhost"):
            gaps = True
    return gaps


def restricted(variant, static=False):
    objs = {}
    for o in manifests(variant):
        md = o.get("metadata") or {}
        objs[(o.get("kind"), md.get("namespace") or "default", md.get("name"))] = o
    out = []
    for w in golden_of(variant, static)["workloads"]:
        kind, name = w["identity"].split("/")[-2:]
        ns = w["identity"].split("/")[-3]
        o = objs.get((kind, ns, name))
        assert o is not None, (variant, w["identity"])
        if restricted_gaps(pod_spec(o)):
            out.append(posture("DARB-POST-026", w["identity"], 150, "low"))
    return out


#  - DARB-POST-020: a Secret of type kubernetes.io/service-account-token:
#    30's kube-system/scanner-admin-token in every variant that keeps it
#    typed (annotation_only has the annotation alone), and 34 k8s_escalate's;
#    the scanner account is bound to cluster-admin, so high 600.
#  - DARB-POST-027: get or list on every Secret, no resourceNames, for a
#    service account (cluster-admin grants are DARB-POST-012's): 21's
#    payments/ci (a Role reading secrets), 30's ci/runner (a ClusterRole
#    with get on secrets) and 41's ops/backup: high 600.
TOKEN_SECRET = f"k8s:{PROD}/kube-system/Secret/scanner-admin-token"
SA = lambda ns, n: f"k8s:{PROD}/{ns}/ServiceAccount/{n}"
RBAC_V06 = {}
for v in ["30_sa_token_secret/explicit_internal", "30_sa_token_secret/fixed", "30_sa_token_secret/group_grant",
          "30_sa_token_secret/other_namespace", "30_sa_token_secret/secret_through_token", "30_sa_token_secret/vulnerable",
          "34_shortest_paths/k8s_escalate"]:
    RBAC_V06.setdefault(v, []).append(posture("DARB-POST-020", TOKEN_SECRET, 600, "high"))
for v in ["21_k8s_secret/fixed", "21_k8s_secret/vulnerable"]:
    RBAC_V06.setdefault(v, []).append(posture("DARB-POST-027", SA("payments", "ci"), 600, "high"))
for v in ["30_sa_token_secret/annotation_only", "30_sa_token_secret/explicit_internal", "30_sa_token_secret/fixed",
          "30_sa_token_secret/group_grant", "30_sa_token_secret/other_namespace", "30_sa_token_secret/secret_through_token",
          "30_sa_token_secret/vulnerable"]:
    RBAC_V06.setdefault(v, []).append(posture("DARB-POST-027", SA("ci", "runner"), 600, "high"))


# Weighted takeover rules (DARB-POST-008 1.3.0, DARB-POST-012 to 015
# 1.1.0, SCORING.md 2.1): the path formula over the fewest-edge walk from
# the best entry, never below the fixed high 600. likelihood = exposure x
# hops (1000 for one hop edge, x 900 for each more; an EXPOSED_TO or
# HOLDS_KEY edge is the exposure, not a hop), then x impact (an
# administrator 1000, a grant on every resource 700, a deletion the jewel's
# classification).
def hops_w(n):
    h = 1000
    for _ in range(1, n):
        h = h * 900 // 1000
    return h


def weighted(exposure, hops, impact):
    return max(600, (exposure * hops_w(hops) // 1000) * impact // 1000)


def band(score):
    return "critical" if score >= 700 else "high" if score >= 450 else "medium" if score >= 250 else "low"


ROLE_ARN = f"arn:aws:iam::{ACCT}:role/payments-api"
#  - POST-008 payments-api: api behind an internet-facing load balancer
#    (exposure 1000), RUNS_AS then ASSUMES (2 hops), impact 700: 630.
#  - 06: api (1000) -> RUNS_AS -> ASSUMES payments-api -> ASSUMES
#    analytics-admin (3 hops): POST-013 at 1000 is 810; POST-014 on the
#    warehouse (pii 900) is 729.
#  - 19 unknown_managed_policy: payments-api (2 hops) deletes the secret
#    (secret 1000): 900.
#  - 29 admin_user: break-glass's own leaked key (exposure 700, no hop):
#    700. 29's deletions and 34's: ci's leaked key (700), one hop to the
#    identity that deletes the pii bucket (900): 630. 34 and 39's admin
#    users: ci mints their keys, one hop (700 x 1000): 700. 39's deletion
#    is 29's: 630.
WEIGHTED = {}
for v in ["01_classic/key_outside_input", "01_classic/vulnerable", "01b_classic_intended/vulnerable",
          "06_role_chain_cross_account/vulnerable", "07_passrole_lambda/vulnerable", "11_boundary_deny/vulnerable",
          "16_malformed_inputs/fixed", "16_malformed_inputs/vulnerable", "17_pod_identity_classic/vulnerable",
          "19_secrets_manager/rewrite_beside_read", "19_secrets_manager/rewrite_only", "19_secrets_manager/unknown_managed_policy",
          "19_secrets_manager/vulnerable", "20_ssm_securestring/rewrite_only", "20_ssm_securestring/vulnerable",
          "33_likely_intended/declared", "33_likely_intended/other_role", "33_likely_intended/route_uncuttable",
          "33_likely_intended/vulnerable"]:
    WEIGHTED[(v, "DARB-POST-008", ROLE_ARN)] = weighted(1000, 2, 700)
WEIGHTED[("06_role_chain_cross_account/vulnerable", "DARB-POST-013", "arn:aws:iam::444455556666:role/analytics-admin")] = weighted(1000, 3, 1000)
WEIGHTED[("06_role_chain_cross_account/vulnerable", "DARB-POST-014", "arn:aws:s3:::acme-analytics-warehouse")] = weighted(1000, 3, 900)
WEIGHTED[("19_secrets_manager/unknown_managed_policy", "DARB-POST-014", f"arn:aws:secretsmanager:us-east-1:{ACCT}:secret:prod/db-aaaaaa")] = weighted(1000, 2, 1000)
WEIGHTED[("29_credential_leak/admin_user", "DARB-POST-013", f"arn:aws:iam::{ACCT}:user/break-glass")] = weighted(700, 0, 1000)
for v in ["29_credential_leak/attach_user_policy", "29_credential_leak/put_group_policy", "29_credential_leak/rewrite_unknown_managed",
          "29_credential_leak/root_key", "29_credential_leak/version_room", "34_shortest_paths/vulnerable",
          "39_rewrite_with_direct/vulnerable"]:
    WEIGHTED[(v, "DARB-POST-014", "arn:aws:s3:::acme-customer-pii")] = weighted(700, 1, 900)
for v, n in [("34_shortest_paths/vulnerable", 3), ("39_rewrite_with_direct/vulnerable", 2)]:
    for i in range(1, n + 1):
        WEIGHTED[(v, "DARB-POST-013", f"arn:aws:iam::{ACCT}:user/admin{i}")] = weighted(700, 1, 1000)

# 41 (catalog 2.5.0): pod isolation and RBAC, from reading the fixture. The
# node-agent DaemonSet: hostPID (DARB-POST-023, high 600), the containerd
# socket and a log directory as hostPath (DARB-POST-024, the socket makes it
# critical 850), SYS_ADMIN (DARB-POST-025, high 600; NET_BIND_SERVICE is not
# dangerous), and no Restricted control (DARB-POST-026, low). The report
# Job: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY written in its env
# (DARB-POST-021, high 600); it meets the Restricted profile. ops/backup
# reads every Secret of the cluster (DARB-POST-027). system:unauthenticated
# is bound to a pod viewer (DARB-POST-028, critical 850). The ops namespace
# has no default-deny NetworkPolicy (DARB-POST-007, base medium 350 x
# confidence medium 700 = 245, low). No AWS input: no path. Exit code 1.
# fixed: the agent keeps to its container and meets Restricted, the job
# reads a Secret, backup reads one named Secret, no anonymous binding:
# DARB-POST-007 alone, exit code 0.
NS41 = lambda kind, name: f"k8s:{PROD}/ops/{kind}/{name}"
E["41_pod_security/vulnerable"] = {"derived_from": "catalog 2.5.0: pod isolation, credentials in a spec, RBAC", "exit_code": 1, "findings": [
    posture("DARB-POST-023", NS41("DaemonSet", "node-agent"), 600, "high"),
    posture("DARB-POST-024", NS41("DaemonSet", "node-agent"), 850, "critical"),
    posture("DARB-POST-025", NS41("DaemonSet", "node-agent"), 600, "high"),
    posture("DARB-POST-021", NS41("Job", "nightly-report"), 600, "high"),
    posture("DARB-POST-027", SA("ops", "backup"), 600, "high"),
    posture("DARB-POST-028", f"k8s:{PROD}//Group/system:unauthenticated", 850, "critical"),
    posture("DARB-POST-007", f"k8s:{PROD}//Namespace/ops", 245, "low")]}
E["41_pod_security/fixed"] = {"derived_from": "catalog 2.5.0: Restricted pods, a Secret reference, a named Secret, no anonymous binding",
                              "exit_code": 0, "findings": [posture("DARB-POST-007", f"k8s:{PROD}//Namespace/ops", 245, "low")],
                              "absent": [{"rule": r, "resource": NS41("DaemonSet", "node-agent")} for r in
                                         ("DARB-POST-023", "DARB-POST-024", "DARB-POST-025", "DARB-POST-026")] +
                                        [{"rule": "DARB-POST-021", "resource": NS41("Job", "nightly-report")},
                                         {"rule": "DARB-POST-027", "resource": SA("ops", "backup")}]}


def catalog_250(variant, doc, static=False):
    fs = []
    for f in doc["findings"]:
        k = (variant, f["rule"], f.get("resource"))
        if k in WEIGHTED:
            f = {**f, "score": WEIGHTED[k], "severity": band(WEIGHTED[k])}
        fs.append(f)
    if not variant.startswith("41_"):
        fs += key_and_tls(variant, static) + RBAC_V06.get(variant, [])
    fs += restricted(variant, static)
    doc["findings"] = fs
    if any(f["severity"] in ("critical", "high") for f in fs) and doc.get("exit_code") in (0, 3):
        doc["exit_code"] = 1  # a finding at --fail-on high comes before a gap's 3
    return doc


for v in sorted(E):
    E[v] = catalog_250(v, E[v])
for v in sorted(STATIC):
    STATIC[v] = catalog_250(v, STATIC[v], static=True)

if __name__ == "__main__":
    for variant, doc in sorted(E.items()):
        write(f"{variant}/expected.json", doc)
    for variant, doc in sorted(STATIC.items()):
        write(f"{variant}/expected.static.json", doc)
    print(len(E) + len(STATIC), "files")
