# ENG-023C: workspace data views

**Executed 2026-12-16 | Branch `feature/eng-023c-data-views` | Result: tested pass locally for the bounded scope below; V14 remains blocked (partial). Not independently reviewed or accepted.**

Trace: ENG-023 (UI portion), UI-001 / V14 (partial), S01b (UI display of cross-tenant denial), S12b (untrusted text rendered inert); ADR-002. Maintainer authorized G3 synthetic work. Synthetic data only. No new dependencies; the frontend lock from ENG-023B is unchanged.

## What was built

- `web/src/api/types.ts`, `shape.ts`, `client.ts`: hand-written types for the 13 ENG-023a workspace endpoints in `docs/api/openapi-v1.json`, with a runtime shape check on every response (a wrong shape is `invalid_response`). All ENG-023a error codes are mapped (`not_found`, `invalid_filter`, `invalid_cursor`, `invalid_page_size`, `service_unavailable`, plus the identity, authorization, audit and validation codes); unrecognised codes stay `unknown_error`. Path identifiers are validated (`[A-Za-z0-9._-]{1,128}`, no `.`/`..`) before any request; filters are closed enum values from the OpenAPI document. A 401 clears the in-memory token and returns the app to sign-in.
- Screens (`web/src/screens/`): Sources (filtered, cursor-paged list; detail; owner history shown as **Withheld** on 403 while the source stays visible), Catalog (profile and mapping revisions with review status), Evidence (lookup by ID; classification, redactions listed as withheld, sealed content as plain text), Jobs (lookup by ID; result state, partial reasons, warnings, and "not verified absence" when `supports_no_matches` is false), ATT&CK (tactics, technique lookup), Detection (use cases labelled as requirements, not validated detections), Compliance (catalogs and controls under a visible "Not a certification." note; certification claim shown as None), Agents (execution shown as Disabled).
- Reserved views (Source health, Coverage, Findings, AI inventory) show "Not yet available" and make no API call.
- Distinct states: loading; error with code and request ID; **withheld** (403); **not found** (404, uniform for absent and other-tenant IDs); **empty** ("not proof that none exist"); **unknown** enum values ("Unknown (not determined)"); null values ("Not recorded"). No view states that anything is secure, compliant or certified.
- Accessibility: tables with captions and column headers, labelled filters and lookup fields, real links and buttons, skip link, focus moved to the heading on navigation.

## Executed checks (local, macOS, Node 22.17.0, npm 11.6.2, Python 3.13.9)

- `npm ci`, `npm run lint`, `npm run typecheck`, `npm test -- --run` (4 files, 78 tests; 81 after the PR #34 review fixes), `npm run build` (JS 255 kB / 78 kB gzip): pass. `npm audit --omit=dev`: 0 vulnerabilities.
- PR #34 review fixes: a filter change now clears the stored cursor stack (page 2, change filter, restore filter lands on page 1); re-submitting the current ID on Jobs, Evidence and ATT&CK refetches, including a retry after an error (`useLookup` reload counter). Both are tested.
- Web tests cover: every screen rendering fixtures; filters and cursor paging in the request URL; 403 as withheld and 404 as not found; another tenant's source ID shown as not found; empty vs withheld vs unknown; path-like IDs refused without a request; hostile text in agent descriptions and evidence content rendered as text (no `img`/`script` elements); reserved views make no calls; no secure/compliant/certified wording on any section; keyboard focus on nav links, filters, row links and paging; sign-in, then a 401 returning to sign-in with the token cleared.
- `tests/test_workspace_ui_v14.py` (6 tests): a build served with the API; two development principals in different tenants (agents list scoped, other-tenant job identical to an absent ID, other-tenant evidence 404); forged `X-Tenant-ID` ignored and a `tenant_id` query rejected; role denial as 403; no cookies; the real `web/dist` served with its assets (skipped when not built).
- Python (before rebase, commit `09b1838`): `ruff check .` pass, `mypy src` pass (115 files), `pytest -q` 1035 passed, 111 skipped (PostgreSQL integration URLs not configured locally), 1 upstream deprecation warning; 177 s.

## V14 status: blocked (partial)

Done: two-principal scope through the same HTTP calls the client makes, and component-level rendering, states, inert text and keyboard focus. Not done:

- **No real-browser run.** The repository has no browser automation dependency (adding Playwright or similar needs dependency approval and browser binaries), so keyboard tab order, CSP enforcement and screen-reader behaviour in a browser are untested. jsdom focus checks are not a tab-order simulation.
- **Two-principal UI flow uses the unit API fixtures** (stub job/evidence services, packaged knowledge); sources and owner history across tenants are covered by ENG-023a's PostgreSQL integration tests, not through the UI.
- **Field health, coverage and findings** views depend on endpoints that are reserved, not served.
- Contrast is computed from the palette, not tool-verified.

## Limitations

- After rebasing onto main (#29 to #33) the API has 16 `/api/v1` paths. `GET /api/v1/compliance/assessment-results` (ENG-039, #33) is not surfaced in the UI yet; it adds no new error codes, so the client mapping stays complete. Source health, coverage and findings remain reserved endpoints and the AI inventory has no endpoint.
- Evidence and jobs have no list endpoint, so they open by ID only.
- Types are hand-written; drift from `openapi-v1.json` is caught only by the shape checks and tests, not by generation.
- Independent review is outstanding. Nothing here is accepted or certified.
