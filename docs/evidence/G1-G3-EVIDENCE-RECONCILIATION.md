# G1 to G3 evidence reconciliation (WP1)

**Date:** 2026-12-16
**Base commit:** `52421d3` (hosted CI run 49811512113 passed `verify`, `web` and `assurance`)
**Scope:** evidence records only. No product code changed. Nothing here is acceptance or
independent review.

## Why

Several blocked manifests named a blocker that a later package has since closed (for example
S02a and V04 waited on ENG-012/014, V10 on ENG-015). Because any blocked manifest beside a pass
keeps a test at partial, those stale records kept tests partial after the work was done.
Historic manifests are never edited, so the manifest schema gained an optional `supersedes`
list and `scripts/build_traceability.py` honours it.

## Supersession rule

- A newer manifest lists earlier manifest file names in `supersedes`.
- A superseded manifest stays in the repository and in the traceability output (marked
  `superseded_by`) but no longer counts toward test status or task counts.
- The target must exist, share the base test ID and must not be a `fail`. A failure is cleared
  only by review, never by a newer local run. Any violation is a structural error (exit 1).
- Tests: `tests/test_release_assurance.py` (listed but not counted, missing/cross-test/self
  targets rejected, fail cannot be superseded).

## Run

Local macOS, Python 3.13.9 (deviation from the 3.13.18 pin), PostgreSQL 16.16 at the pinned
digest in a throwaway loopback container with generated credentials. Provision, migrate, then
the full suite: **1671 passed, 2 skipped** (destructive restore test not enabled; `web/dist` not
built). `ruff check` and `mypy src` pass. `ruff format --check` reports 3 files that are already
unformatted on `main` (not touched here; CI does not run the format check). Local
`uv lock --check` cannot run without the pinned interpreter; lock consistency rests on the hosted
CI `uv sync --locked` step.

## Manifests added

| Manifest | Status | Supersedes | Basis |
| --- | --- | --- | --- |
| S02a-reconcile-20261216 | pass | S02a-eng006-blocked, S02a-eng009-blocked | ENG-012 adapter exists; fixture-ID, path and cross-tenant tests pass |
| V04-reconcile-20261216 | pass | V04-eng006-blocked, V04-eng007-blocked | ENG-012/014 exist; all result states tested |
| V10-reconcile-20261216 | pass | V10-eng008-blocked | ENG-015 report replay tested |
| V02-reconcile-20261216 | pass | V02-eng006-not-run | ENG-011 inventory tested |
| S07b-reconcile-20261216 | pass | S07b-blocked | ENG-013 quarantine tested |
| V09-reconcile-20261216 | pass | V09-blocked | ENG-019 lifecycle tested |
| V12-reconcile-20261216 | pass | V12-blocked | G0-05 OCSF and G0-06 ATT&CK imports tested |
| S08b-eng002 | pass | none | ENG-002 had no manifest; CI least-privilege and build evidence |
| V00-pins-20261216 | pass | none | Pins, digests and locks only |
| V00-adr-20261216 | blocked | none | ENG-001 maintainer decisions |

## Traceability before and after

| Measure | Before | After |
| --- | --- | --- |
| Tests with pass evidence | 17 | 22 |
| Tests partial | 19 | 15 |
| Tests blocked | 3 | 3 |
| Tests with no evidence | 1 (V00) | 0 |
| Requirements with pass evidence | 11 | 16 |
| G1 to G3 tasks with no manifest | ENG-002 | none |
| Active blocked or not-run manifests | 32 | 24 |

Changed tests: V02, V04, V09, V10, V12 partial to pass evidence; V00 no evidence to partial.

## Left blocked on purpose

| Manifest | Why it stays |
| --- | --- |
| S01b-eng009 | No single test exercises the full S01b operation matrix (create/update/cancel/evidence/export, tenant A vs B) |
| S04a, S04c | Job and export audit tests exist, but no record yet maps them to every S04a field and S04c recovery case |
| S09a-eng006 | No concurrency-cap test found |
| S02b-eng025 | Superseding needs a fresh started-container egress run (WP9) |
| S03b, S04d, S08a/c/d, S10a, V03, V14, V15, V17, V19 | Owned by WP2 to WP9 of the close-out plan |
| V00-adr | ENG-001 maintainer decisions |
