# ENG-012 local fixture adapter: evidence

**Gate:** G2, synthetic only, under the maintainer's 2026-12-15 G1-G3 synthetic authorization. **Trace:** V04 (TEL-004), S02a, S06a/S06d, S09a, F06. **Status:** tested-pass locally. Not accepted; independent review is outstanding.

## Implemented

- `src/cdos/adapters/fixture.py`: `FixtureAdapter.execute(AuthorizedQuery, *, cancel=None, deadline_at=None) -> QueryResult` implements the ENG-006 read-only connector protocol for connector `cdos-fixture-network` (capability 1.0.0: metadata, sample, aggregate; JSON).
- **Enumerated fixtures only.** A closed in-code `FixtureCatalog` names each dataset by ID. A server-configured `FixtureBindingSet` maps (tenant, source) to a fixture ID; IDs must match the ENG-006 `Identifier` pattern, so paths, URLs and file names are rejected. Packaged files (`src/cdos/adapters/fixture_data/`) are SHA-256 pinned, must declare `contains_real_data: false` and the owning tenant; a mismatch fails closed (`failed/fixture_integrity`). No network access, no caller paths.
- **Datasets:** `network-sample-tenant-a-v1` (24 records, incl. one missing source time, one explicit null, one absent field), `network-sample-tenant-b-v1` (12), generated `network-bulk-tenant-a-v1` (1,500 rows with ten 230-character fields, for cap tests), and F06 fault fixtures: throttled, unavailable, timeout, source error, partial page (after 10 records) and slow (1 simulated second per record). Synthetic, independently authored, RFC 5737 addresses.
- **Execution bounds:** half-open UTC window on source time (records without a valid time are excluded and flagged `source_time_incomplete`); field allowlist rechecked against the capability; rows capped at min(budget, capability, 1,000); bytes at min(budget, capability, 2 MiB) using the result contract's byte measure; deadline from the injected clock (min of budget, capability and the job lease/deadline).
- **Filter semantics (in memory):** no type coercion (string "443" never equals 443; booleans never equal numbers). Absent or null fields satisfy no predicate, including `ne`; `not` inverts, so `not(eq)` matches an absent field. Ordering applies only to number/number or text/text.
- **States:** complete; partial (row_limit, byte_limit, deadline, page_unavailable; deadline/page make the count unknown); denied (`source_not_bound`, `fixture_not_authorized`, `tenant_mismatch`); unavailable (`throttled`, `source_unavailable`); invalid (`fixture_unknown`, `capability_mismatch`, `field_not_supported`); cancelled (`cancel_requested`); failed (`source_timeout`, `source_error`, `fixture_integrity`, `result_contract`). Only complete with a known zero count supports "no matches". A record without a valid source time that satisfies the filter has unknown window membership: the sample or aggregate result is partial (`source_partial`, `match_count_unknown`), never complete and never verified absence (PR #15 review fix; tested including the src port 50007 record). An undated record that the filter rules out does not block a complete zero.
- **Job path:** `fixture_query` is enabled. `FixtureQueryWorker.run_once` leases, starts (job recheck), reads the submitter via `JobService.on_behalf_of` (recheck, audited `job_context_read`), re-authorizes with `authorize_query` against the ENG-011 `QueryInventoryResult` and the tenant grant set, runs the adapter, `verify_result`, then `JobService.record_query_result`. A missing source in a truncated inventory becomes `unavailable/inventory_partial`, not denied.
- **Stored result:** `QueryResultSummary` (state, reason, partial reasons, warnings, counts, bytes, source time bounds, SHA-256 of the returned payload). No rows or bucket values; at most 4 KiB.
- **State to job mapping:** complete/partial -> succeeded; cancelled -> cancelled; denied -> failed `authorization_revoked` (not retryable); invalid -> failed `query_invalid` (not retryable); unavailable -> failed `source_unavailable` (retryable); failed -> failed `executor_timeout` or `executor_failed`.
- **Migration `20261216_0006`:** adds `job_run.result_summary` (JSONB, object, <= 4096 bytes, finished statuses only), extends `ck_job_run_error_code` and adds a trigger that allows writing the summary only on an active-to-finished transition and clearing it only on requeue. It chains onto ENG-008's `20261216_0005` (rebased after PR #16 merged). Upgrade, a downgrade -1/upgrade round trip and the full suite were run locally on the rebased branch.

## Executed checks (local, commit a53e897bed617786cc63782a9126be23dbdcf899)

- After rebasing onto main with ENG-008/018/033: `uv run --frozen pytest` 731 passed, 0 skipped (integration enabled); `ruff check .` and `mypy src` (70 files) pass.
- Before the rebase: `uv run --frozen pytest`: 441 passed, 0 skipped after the PR #15 review fix (integration enabled; was 438). New: 39 adapter unit tests, 18 job contract/mapping unit tests, 5 PostgreSQL integration tests (end-to-end submit/lease/start/context/succeed with the audit outcome sequence; complete zero; throttled then retry clearing the summary; cross-tenant fixture binding denied and not retryable; tenant B without grants denied and audited only in tenant B; tenant B worker cannot lease tenant A jobs; summary immutable to the runtime role).
- `uv run --frozen ruff check .` and `uv run --frozen mypy src`: pass. `ruff format --check .` flags only `scripts/provision_database.py`, unchanged from main.
- Environment: local macOS, Python 3.13.9 (deviation from pinned 3.13.18), PostgreSQL 16.16 pinned digest on 127.0.0.1:5547. Hosted CI is authoritative.

## Limitations

- Profile/schema references on the capability are candidates; the reviewed OCSF network mapping is ENG-013.
- The integration test supplies an in-memory `QueryInventoryResult` rather than a persisted ENG-011 inventory; the worker accepts any `query_inventory`-shaped callable.
- No continuation cursor: the query contract has none, so paging appears only as the injected `page_unavailable` partial.
- Faults are static per fixture; the cancel hook is not yet wired to job cancellation (a cancelled job's later result is rejected by fencing).
- A summary digest over a small synthetic payload is not a confidentiality control.
- S02b runtime network denial is not tested here (no network code exists in the adapter; this is not a network-boundary test).
- Independent review is outstanding. Nothing here is accepted or certified.
