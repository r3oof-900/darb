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

### Rule catalog

- 2.2.0: `DARB-POST-009` (the root user has an active access key,
  critical).
