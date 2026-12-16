# ENG-023a: read-only /api/v1 workspace API

**Executed 2026-12-16 UTC | Branch `feature/eng-023a-workspace-api` | Result: tested pass for the bounded scope below. Not independently reviewed or accepted.**

Traceability: ENG-023 (API portion, split as ENG-023a), UI-001 / V14 (API portion), S01, S12;
REG-01, REG-12. Maintainer authorized G3 synthetic work. Synthetic data only; no live sources,
model or tool execution, and no mutations.

## What was built

- `src/cdos/api/routes/`: GET-only routers (15 paths under `/api/v1`, including the existing
  `whoami` and `system/capabilities`):

  | Path | Source package | Notes |
  | --- | --- | --- |
  | `GET /api/v1/sources`, `/sources/{id}` | ENG-011 | enum filters `eligibility`, `owner_status`, `resolution`, `source_format` |
  | `GET /api/v1/sources/{id}/owner-history` | ENG-011 | tenant admin only (`source_owner_history`) |
  | `GET /api/v1/catalog/profiles`, `/catalog/mappings` | ENG-010/019 | every revision with effective status (approved, candidate, ...) |
  | `GET /api/v1/evidence/{id}` | ENG-008 | classification-gated, sealed (redacted) content; no tenant or sealer IDs |
  | `GET /api/v1/jobs/{id}` | ENG-007 | summary only; no lease, fencing, idempotency or parameter digest |
  | `GET /api/v1/attack/tactics`, `/attack/techniques/{id}` | G0-06 | pinned ATT&CK subset, revoked/deprecated flags |
  | `GET /api/v1/detection/usecases` | ENG-020 | requirements with review status, not validated detections |
  | `GET /api/v1/compliance/frameworks`, `/compliance/controls` | ENG-039 | catalog only; `certification_claim=false` |
  | `GET /api/v1/agents` | ENG-033 | registry definitions; agents only within their tenant scope; `execution_enabled=false` |

- Every route takes the verified bearer principal; the tenant comes only from it (URL, query and
  `X-Tenant-ID` are ignored). Inventory, evidence and job reads go through their services, which
  apply the policy engine, protected audit and PostgreSQL RLS. Reference knowledge reads go
  through `AuditService.execute_read` with new policy resource types `workspace_knowledge`
  (admin, analyst, evidence reviewer, catalog reviewer) and `agent_definition` (admin, analyst,
  catalog reviewer). Runtime worker and action approver are denied.
- Uniform denial: absent and other-tenant sources, evidence and jobs answer the same 404
  `not_found` body; evidence above clearance or with an integrity mismatch also answers 404.
  Role denial answers 403 before any lookup, so it is not an existence oracle.
- Pagination: opaque versioned cursor, `limit` 1 to 100 (default 50). Filters: closed
  allowlist per endpoint; unknown or repeated parameters are rejected.
- Stable codes: `not_found`, `authorization_denied`, `invalid_request`, `invalid_filter`,
  `invalid_cursor`, `invalid_page_size`, `audit_unavailable`, `operation_failed`,
  `service_unavailable`, plus the existing `identity_*` codes. Errors never echo input.
- Responses are JSON with `X-Content-Type-Options: nosniff` and, under `/api/`,
  `Cache-Control: no-store`. Untrusted text (for example agent descriptions) is returned as data.
- Extension points: `/api/v1/health/sources`, `/api/v1/coverage`, `/api/v1/findings` are
  reserved, not mounted (`routes/extensions.py`); later packages add routers through
  `build_workspace_router(extra=...)` with the same context.
- OpenAPI: `scripts/export_openapi.py` writes `docs/api/openapi-v1.json`; `--check` and a unit
  test fail when the committed file drifts.

## Tests

- `tests/test_workspace_api.py` (unit, TestClient): GET-only surface, authentication on every
  path with no audit rows written, role denials audited, knowledge reads audited in the caller's
  tenant, cursor paging bounds and disjoint pages, specific validation codes, unknown/repeated
  parameters, inert untrusted text, tenant-scoped agents with forged headers, job/evidence
  uniform denial (stub services), fail-closed unconfigured services, OpenAPI drift.
- `tests/integration/test_workspace_api_db.py` (PostgreSQL, real inventory/evidence/job
  services and protected audit): cross-tenant source, evidence and job reads equal an absent ID
  (404), redacted evidence view, tenant-scoped paging and filters, owner history admin-only,
  audit rows for `source`, `workspace_knowledge`, `agent_definition` and a denied
  `source_owner_history` decision.

Results (local, commit de8f3f4): `ruff check .` pass, `mypy src` pass (114 files), `pytest` 1121 passed, 0 skipped (integration on PostgreSQL 16.16 pinned digest); the 49 new ENG-023a tests pass. Manifests: `evidence/manifests/S01-eng023a-pass.json`, `S12-eng023a-pass.json`, `V14-eng023a-blocked.json` (UI not built).

## Limitations

- Job and evidence role/uniform mapping in the unit suite uses stubs; the integration suite
  covers the real services for cross-tenant and success paths.
- No database migration was needed: the audit `resource_type` column is unconstrained text
  (30 chars); the allowlist lives in `AuditRecord`.
- The API depends on the development identity provider (evaluation mode only); enterprise
  identity remains G5 work. No rate limiting yet (ENG-025).
- Local run on Python 3.13.9 (pinned 3.13.18); hosted CI is authoritative.
- Independent security review of the API boundary has not happened.
