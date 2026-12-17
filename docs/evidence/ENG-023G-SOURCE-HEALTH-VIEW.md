# ENG-023g: Source health workspace view

**Executed 2026-12-17 | Branch `feature/source-health-view` | Version 0.6.0 → 0.7.0 | Result: tested pass locally for the bounded scope below. Not independently reviewed or accepted.**

Trace: ENG-023 (G3 telemetry workspace: field health), V14 (partial), S01, S12; TM-01 (tenant scope), TM-13 (untrusted display); REG-01 (authorization boundary), REG-12 (purpose-limited evidence access). Data from ENG-014/021 health assessments through the ENG-023d API. Synthetic fixtures only. No new dependencies.

## What changed

- **Harness** (`scripts/v14_browser_harness.py --database`): seals a synthetic ENG-014 health assessment for every harness source, through the audited evidence service as each tenant's admin. Tenant A's first source is a complete query and its second a partial one (`row_limit`). Tenant B gets one complete assessment. The workspace is given `PostgresHealthReader`.
  - The health fixture records (`fixtures/records/f05`) belong to the harness health profile, so the assessed copy of each inventory record is pinned to that profile. The source ID stays the inventory's.
- **Client** (`web/src/api/client.ts`): `sourceHealth()` and `sourceHealthOf(id)` for `GET /api/v1/health/sources[/{id}]`.
  - Every field is shape-checked: axes, field-class counts, time classes and flags, owner, versions and the required-field ratio.
  - The list must carry a non-negative integer `withheld_above_clearance`.
  - Anything else is rejected as `invalid_response`. The identifier is validated before any request.
- **Screen** (`web/src/screens/SourceHealth.tsx`), enabled in `routes.ts`:
  - **List:** result (complete, partial with reasons, or not observed), the observed, adequate and tested axes, event counts and owner. Filters use the closed `result_state` and `owner_status` sets.
  - **Notes on the list:** a note says observed is not detection, and tested stays unknown without test evidence. A withheld count shows when assessments are above the caller's clearance.
  - **Detail:** all seven axes with reasons, field quality counts, event-time classes and flags, required fields present, versions, the evidence link (sealed record), seal verification and limitations.
  - Unknown is shown as "Unknown (not determined)", never as yes or no. All server text renders as inert text.

## Executed checks (local, macOS, Python 3.13.9 venv, Node 22.17.0, PostgreSQL 16.16 pinned digest on a loopback port)

| Check | Result |
|---|---|
| `ruff check .` | pass |
| `ruff format --check` (changed Python files) | pass |
| `mypy src tests/integration/test_harness_health_db.py` | pass (188 files) |
| `pytest` (full suite, PostgreSQL integration enabled) | 1703 passed, 2 skipped (destructive restore not enabled; `web/dist` not built at run time) |
| `tsc --noEmit` | pass |
| `eslint .` | pass |
| `vitest run` | 6 files, 109 tests passed |
| `scripts/build_sbom.py --check`, `scripts/export_openapi.py --check` | pass |

New tests:
- `tests/integration/test_harness_health_db.py` (4, against the real harness and database):
  - Each tenant sees only its own sources' health.
  - Partial telemetry reads as partial, with adequacy unknown, never adequate. Tested stays unknown.
  - A `result_state` filter narrows the list.
  - Another tenant's source and a missing one get the same 404 body.
  - An invalid filter gets 422 `invalid_filter`, a malformed ID 422 `invalid_request`, and no or a forged token 401.
- `web/src/screens/sourceHealth.test.tsx` (6):
  - The list shows complete and partial, with unknown axes as unknown.
  - Filter values and paging work.
  - The withheld count and empty list are worded as not proof of absence.
  - Detail shows axes, field and time quality and links, with hostile text inert.
  - 404 shows as not found and 403 as withheld.
  - Malformed axis items, a missing withheld count and a traversal-style identifier are refused, with no request sent for the last.

## Real-browser check (headless Chrome, `a.analyst`, actor `442e1714-…8cf400`, tenant `…000a`)

Screenshots are in `evidence/eng-023g/20261217/` (SHA-256):

| File | What | SHA-256 |
|---|---|---|
| `source-health-list-1280.png` | List at 1280px, this branch | `98d59f7e…7e` |
| `source-health-detail-1280.png` | Partial source detail at 1280px, this branch | `228299f1…27` |
| `source-health-list-390-main-layout.png` | List at 390px on current `main` layout | `fbe20917…52` |
| `source-health-list-390-with-pr66.png` | List at 390px with PR #66's stylesheet applied (not committed) | `5de18533…6e` |
| `source-health-detail-390-with-pr66.png` | Detail at 390px with PR #66's stylesheet applied (not committed) | `0a3d8002…3e` |

- **1280px:** both sources are listed, one complete and one partial (`row_limit`). Tested reads "Unknown (not determined)", and adequate is unknown for the partial source. No errors, and the page does not scroll sideways.
- **390px on this branch alone:** the page is 446px wide, and some headers break mid-word. That is the pre-existing layout defect fixed by PR #66. With #66's stylesheet applied, list and detail are 375px wide (the viewport), with nothing outside a table frame.
- **Console:** only a `favicon.ico` 404.

## Reviews (author self-review, not independent)

- **Security:** no new endpoint, role or dependency. Reads go through the existing audited, RLS-scoped health API. The harness seals only synthetic records, as each tenant's own admin. The client rejects malformed responses and identifiers before rendering or requesting. Screenshots hold synthetic IDs only, with no credential. Findings: none medium or higher.
- **Quality:** low, not fixed: the list shows source IDs rather than names (an API limit), and some short column headers wrap at desktop width on current `main` (fixed by PR #66).

## Limitations

- At phone width this screen needs PR #66. Until #66 merges, the 390px layout has the old overflow.
- The harness health records are a fixed synthetic sample: the same seven rows for every source.
- No screen reader run (V14 assistive-technology scope stays blocked).
- Source display names are not shown on this screen. The health API returns source IDs only, so the detail links to the inventory record.
