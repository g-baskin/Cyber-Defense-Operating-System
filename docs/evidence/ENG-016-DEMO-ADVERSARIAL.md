# ENG-016 evidence: local vertical-slice demo and adversarial integration suite

**Status:** bounded tested pass (automated local), 2026-12-16. Independent review is outstanding; this is not acceptance, and nothing here claims compliance, certification or independent review.
**Trace:** V02, V04, V07, V10, V11, V15 (subset); S01–S07, S09, S12 (applicable subcases); A04. Depends on ENG-009 and ENG-015.

## Implemented

- `scripts/demo_vertical_slice.py`: a one-command, two-tenant synthetic slice over the real services on a fresh migrated database. The stages are:
  1. ENG-011 onboarding;
  2. ENG-012 fixture adapter collection as ENG-007 `fixture_query` jobs, including a throttled source that hits the retry cap;
  3. ENG-013 OCSF normalization;
  4. ENG-014/021 health and quality;
  5. ENG-008 sealed assessments;
  6. ENG-015 findings, sealed report and export, plus a cross-tenant export probe.

  The script prints a deterministic summary and writes the summary, the exports and a run-evidence record. How to run it: [DEMO.md](../DEMO.md).
- `tests/integration/test_adversarial_eng016.py`: 11 PostgreSQL integration tests over the same wiring.

## Executed checks

- `uv run --frozen pytest -q tests/integration/test_adversarial_eng016.py` on the pinned PostgreSQL 16.16 image (digest `cd0e9518…7e8ef37`), with separate runtime, audit-append and migrator roles: **11 passed, 0 failed, 0 skipped**.
- `uv run --frozen ruff check .`: pass. `uv run --frozen mypy src`: pass (125 files). The demo script also passes `mypy --strict`.
- **Full suite:** not run locally for this package, because of machine load. Hosted CI on the pull request runs the full suite with PostgreSQL and is the authoritative result. The last local full run, on unmodified main `0e6e4ca`, was 1209 passed, 0 skipped.
- **Demo:** one run on a truncated database at commit `7dcb50b`. Output:

```text
tenant A (00000000-0000-4000-8000-00000000000a)
  edge-fw-01: job succeeded x1; result partial matched=None returned=11; normalized 5/8 accepted; observed=yes adequate=no
  edge-fw-02: job failed x2, retry retry_limit_reached; result unavailable/throttled matched=None returned=0; normalized 0/0 accepted; observed=unknown adequate=unknown
  findings: coverage_gap(medium), field_required_missing(medium), field_required_missing(medium), ownership_unassigned(low), source_observation_unknown(medium), time_quality_defect(medium)
  report: confidential sealed, digest 81e64d6c58319787; export 1 report(s), same tenant True
tenant B (00000000-0000-4000-8000-00000000000b)
  edge-fw-01: job succeeded x1; result complete matched=12 returned=12; normalized 3/5 accepted; observed=yes adequate=no
  findings: field_required_missing(medium), field_required_missing(medium)
  report: confidential sealed, digest ad23e62be548b249; export 1 report(s), same tenant True
cross-tenant export probes: a_reads_b_named_other_tenant=denied, a_reads_b_own_tenant_label=denied, b_reads_a_named_other_tenant=denied, b_reads_a_own_tenant_label=denied
summary digest f993b37b28d6a5ec1e9fba620089441ff0d2592afb8a8d5ae2056b4b782f7c0d
```

## Test to V/S map

| Test | IDs |
| --- | --- |
| `test_demo_replays_deterministically_on_a_fresh_schema` | V10, V15 (subset), S07a, S03b, S12a, S02c |
| `test_cross_tenant_service_reads_and_writes_match_missing` | S01b, S02c, V02, V11 |
| `test_cross_tenant_api_reads_are_the_same_404_and_writes_are_not_routed` | S01b, S12b, V14 (API portion only) |
| `test_missing_evidence_fails_closed_without_writes` | S07d, S05c, V10 |
| `test_partial_and_unavailable_telemetry_stay_unknown_not_absent` | V04, V07, S07c, S09a |
| `test_revoked_submitter_mid_flow_fails_the_job_closed` | S01d, S06d, S09b |
| `test_revoked_and_expired_sessions_cannot_seal_or_export` | S01d, S01e, S04a |
| `test_job_failure_retry_cap_and_overbound_request` | S09a, S09b, V04 |
| `test_audit_write_failure_rolls_back_each_business_write` | S04c |
| `test_privileged_tamper_of_sealed_evidence_is_detected_on_read_and_export` | S07d, S04b, S05c |
| `test_self_approval_and_cross_tenant_approval_are_denied` | A04, S06b, S01b, S04a |

## V/S coverage for the ENG-016 subset

| ID | Result | Reason |
| --- | --- | --- |
| V01 | not run here | No profile import in this package; ENG-017 evidence stands. |
| V02 | pass | Cross-tenant source read and update behave the same as a missing source. |
| V04 | pass | Partial result has an unknown count; a throttled result is unavailable; neither supports "no matches". |
| V05, V06, V08 | partial | The demo exercises normalization, quarantine and time quality, but this suite asserts no new V05/V06/V08 outcome. ENG-013/017/021 tests remain the evidence. |
| V07 | pass | An unavailable source stays unknown on observed and adequate; the report counts zero verified-zero findings. |
| V10 | pass | Two fresh runs give the same summary and report digests; generated IDs differ. |
| V11 | pass (narrow) | Cross-scope update is denied; cross-tenant owner assignment is not re-tested here. |
| V15 | blocked | The demo ran locally with generated credentials and a loopback database. Not exercised: artifact build, restart, backup/restore, teardown, and host or container egress enforcement. |
| S01 | pass | Services and API give uniform not-found; a revoked submitter, a revoked admin session and an expired reviewer session are all denied mid-flow. |
| S02 | partial | S02c tenant isolation in worker and export passes. S02b runtime egress was not tested at the network boundary. |
| S03 | partial | S03b: generated credentials are absent from written artifacts. Logs and CI output were not scanned. |
| S04 | pass | An audit outage rolls back source, job, evidence and finding writes; a denial stays denied; denials are audited. |
| S05 | pass | Missing evidence is refused for findings, report and export; export is own-tenant only. |
| S06 | pass | Self-approval and cross-tenant approval are denied; the worker rechecks the submitter. |
| S07 | pass | The runtime role cannot alter evidence; a privileged out-of-band change is detected on read and export (`integrity_mismatch`). |
| S08, S10, S11 | not applicable here | SDLC, supplier and control-mapping groups are outside this package. |
| S09 | pass | Two attempts, then `retry_limit_reached`; an over-budget request is rejected; a revoked job is not retryable. |
| S12 | pass | The foreign ID is absent from the 404; write methods return 405 uniformly; cross-tenant export is denied. |

Machine-readable records: `evidence/manifests/*-eng016-*.json`, 15 pass and 1 blocked (V15).

## Defects and gaps found

- **No product defect found.** No tests are marked xfail.
- **Fixed in the new demo code (not product code):**
  - The health `result_ref` for the throttled source embedded the generated job ID. That leaked a volatile value into the assessment and finding digests and broke replay. It now uses the job's idempotency key.
- **Gap 1: collection does not feed normalization. Closed by ENG-016b** ([evidence](ENG-016B-COLLECT-NORMALIZE.md)). A succeeded job now seals its rows as a `collection_batch` evidence item. The normalizer loads that batch by ID and digest through an explicit adapter-to-harness bridge, and health cites the batch and the normalized output. The demo output recorded above predates this change; see [DEMO.md](../DEMO.md) for the current output.
- **Gap 2: catalog approval in memory only.** The harness profile and mapping exist only as candidates and are promoted in memory for the demo. A reviewed catalog approval is still needed.
- **Gap 3: egress control not fully verified.** The demo's socket guard covers Python sockets. libpq is limited by a strict single-loopback URL check: libpq destination query options and multi-host or socket netlocs are refused, and so are the `PGHOST`, `PGHOSTADDR`, `PGPORT`, `PGSERVICE`, `PGSERVICEFILE` and `PGSYSCONFDIR` variables (34 unit tests in `tests/test_demo_url_guard.py`, after PR review). Runtime egress at the host and container boundary is unverified.
- **Behaviour note.** Exporting an unknown evidence ID is refused (`FindingDenied`), not returned as an empty export. This fails closed and is recorded as observed behaviour.
- **Tamper limit.** Tamper detection relies on stored digests. A privileged actor who can recompute digests is not addressed; that is a REG-04/07 later gate.

## Limitations

- Python 3.13.9 locally; the pin is 3.13.18.
- Development identities only.
- Synthetic data only: no live source, customer data, model call, source write or runtime network.
- No independent review.
