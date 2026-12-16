# ENG-023d: read-only health and findings workspace endpoints

**Executed 2026-12-16 UTC | Branch `feature/eng-023d-findings-health-api` | Result: tested pass for the bounded scope below; full suite verified by CI. Not independently reviewed or accepted.**

Traceability: ENG-023 (API portion), UI-001 / V14 (API portion), V04, V07, V10, V11, S01, S12;
REG-01, REG-12. Builds on ENG-014/021 (health assessments) and ENG-015 (findings). Synthetic data
only. No mutations. `/api/v1/coverage` stays reserved for ENG-038.

## What was built

- `GET /api/v1/health/sources` and `GET /api/v1/health/sources/{source_id}` return the latest
  sealed ENG-014/021 health assessment summary per source:
  - the seven axes with their states and reasons;
  - the observed counts, result state and partial reasons;
  - field quality classes, event-time classes and time flags;
  - the owner state (assigned or unassigned) and the versions;
  - the limitations, plus the evidence ID, record and content digests and seal time.

  `src/cdos/health/reader.py` reads `assessment_output` evidence with record format
  `cdos.health.assessment/v1` under forced RLS. It re-verifies the seal and checks that each
  record is bound to the right tenant and source, and it fails the read closed (503
  `operation_failed`, audited outcome `failed`) if a record does not verify. When a source has
  several seals, the latest wins, with ties broken by evidence ID. Records above the caller's
  evidence clearance are withheld and counted (`withheld_above_clearance`). Reads are audited as
  an evidence `list` in the caller's tenant. The list filters are `result_state` and
  `owner_status`, both closed value sets.
- `GET /api/v1/findings` and `GET /api/v1/findings/{finding_id}` sit on
  `FindingService.list_findings`, which authorizes and audits the read and keeps its
  redaction boundary: status actors and notes are dropped below confidential clearance. The list
  filters are `kind`, `severity`, `status` and `source_id`, with cursor pages of up to 100.
- Common patterns: tenant only from the verified principal; another tenant's source or finding
  returns the same 404 body as a missing one; the runtime worker is denied (403); unknown or
  repeated query parameters are rejected (`invalid_filter`); responses use the stable error
  codes. `docs/api/openapi-v1.json` is regenerated (20 `/api/v1` paths).

## Tests and results

- `tests/test_findings_health_api.py` (unit, 16):
  - authentication on all four paths, with nothing audited;
  - worker denial;
  - tenant scoping, plus finding redaction for analysts versus admins;
  - the uniform cross-tenant 404 for findings and health;
  - filters, cursor walks and validation codes;
  - audit rows for health reads;
  - clearance withholding;
  - a tampered record failing closed with an audited failure;
  - deterministic latest-per-source selection.
- `tests/integration/test_findings_health_api_db.py` (PostgreSQL 16.16 pinned digest, own
  container on a random port, removed by exact ID): real RLS for tenant scoping, the uniform 404
  for another tenant's source and finding, worker 403, and audit rows for the allowed evidence and
  finding reads and the denied finding read. Run before the final rebase together with the
  workspace and findings integration suites: 12 passed.
- Local run after rebasing onto `origin/main` (including #32, #33, #35, #37):
  - `ruff check .` passes and `mypy src` passes (146 files).
  - `tests/test_findings_health_api.py`, `tests/test_workspace_api.py` and
    `tests/test_compliance_oscal.py`: 81 passed.
  - **The full test suite was not run locally. It is verified by hosted CI on the PR, which is
    authoritative.**

## Limitations

- `list_findings` loads all of the tenant's findings before filtering and paging in memory, and
  the health reader caps at 2,000 sealed assessments per tenant. Both are fine for synthetic P1,
  but neither is a scalable query.
- Health shows only the latest sealed assessment per source; there is no history or trend view
  (UI-002 later).
- The integration test was not rerun after the last rebase; CI covers it.
- Local Python 3.13.9 (pinned 3.13.18). Independent review has not happened.
