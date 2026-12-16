# ENG-036b evidence: cases API

**Status:** bounded tested pass (automated local), 2026-12-16. Independent review is outstanding; this is not acceptance.
**Trace:** AGT-002 (synthetic portion, API), TEL-010; S01, S04, S06, S12. Builds on ENG-036 (`CaseService`) and the ENG-023a route patterns. Synthetic, model-disabled; nothing executes.

## Implemented (`src/cdos/api/routes/cases.py`)

- **Reads:** `GET /api/v1/cases`, `/cases/{case_id}`, `/cases/{case_id}/timeline`, `/alerts`, `/investigation-questions`.
  - Pages are capped at 100 with an opaque cursor, and unknown query parameters are rejected.
  - Case detail and timeline redact the people involved (actors, authors, reviewers, owner label) below confidential clearance.
- **Writes, all POST:** `/cases`, `/cases/{case_id}/links`, `/status`, `/owner`, `/verdicts`, `/verdicts/{verdict_id}/review`, `/answers`, `/export`.
  - Every write calls `CaseService`, so the policy check, the change and the protected audit share one transaction.
  - Bodies are strict Pydantic models: extra fields are forbidden, strings and lists are bounded, the rationale is 20 to 500 characters and citations are 1 to 20.
- **Transport:**
  - Authentication is bearer-only; cookies are never read.
  - JSON only, otherwise 415 `unsupported_media_type`.
  - Bodies over 16 KiB get 413 `request_too_large` from the ASGI `BodyLimitMiddleware` (`src/cdos/api/body_limit.py`). It refuses a declared `Content-Length` over the cap before the app runs. It also counts the bytes actually received, chunked or not, and answers 413 as soon as the cap is passed, before FastAPI buffers, parses or validates anything. Malformed oversized JSON therefore gets 413, not 422.
- **Errors (fixed codes):**
  - 404 `not_found`: a missing case or verdict, and a case of another tenant (same response).
  - 409 for idempotent conflicts: `link_exists`, `answer_exists`, `verdict_already_reviewed`, `invalid_transition`, `confirmed_verdict_required`.
  - 422 for rejected inputs, such as `evidence_not_verified` or `agent_ref_required`.
  - 403 `authorization_denied` for every other denial, including self-review and agent review or close.
  - 503 `audit_unavailable` or `service_unavailable`. Evidence-store failures during export (`EvidenceUnavailable`, redaction or evidence contract errors) are 503 `service_unavailable`.
- **Agents:** agent principals (runtime worker) can only propose. Review and status changes are denied by policy and the service.
- **Service and contract:** `CaseService.list_cases` and `list_alerts` are new audited paged reads. `WorkspaceServices` gains `cases` and `case_evidence`. `docs/api/openapi-v1.json` is regenerated, and the route-count test expects only case write paths to allow POST.

## Executed checks

- `ruff check` and `mypy src`: pass.
- `tests/test_cases_api.py`: **40 passed**. Covers bearer-only auth with cookies ignored, fail-closed without the service, 413 and 415, a chunked oversized body with no Content-Length (413, no audit rows), malformed oversized JSON (413, not 422), the middleware stopping reads at the cap, export evidence-store failures giving 503, strict bodies with 422, the question library paged and audited, and the error mapping.
- `tests/integration/test_cases_api_db.py` on pinned PostgreSQL 16.16: **5 passed**. Covers:
  - cross-tenant 404 on all 9 case routes, with `case_not_found` audited;
  - role denials and self-review 403;
  - conflicts returning 409;
  - an agent verdict staying proposed until a human confirms it;
  - analyst redaction and timeline paging;
  - export, and the alert list scoped to the tenant;
  - case audit rows written, and an oversized body getting 413 with no audit row.
- `tests/test_workspace_api.py`: passed after rebasing on #40; it expects 40 `/api/v1` paths (the printed count), with POST only on the case write paths.
- Web: `CASES_API_ENABLED` is now true in `web/src/routes.ts`. The client case types match the served OpenAPI; the server also returns an `index` object on case detail, which the client does not read. `npm ci`, lint, typecheck, test (101 passed) and build pass.

## Limitations

- Python 3.13.9 locally (pinned 3.13.18 not installed). No independent review.
- Alerts have no create endpoint; they are created through the service in synthetic fixtures.
- Exports need the tenant admin role, because sealing evidence requires create rights.
- There are no idempotency keys: retries surface as stable 409 conflict codes rather than replayed responses.
- Request-size and rate limits are per request only; there is no rate limiting.
