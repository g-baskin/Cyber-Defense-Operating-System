# ENG-014 telemetry health and expected-versus-observed: evidence

**Gate:** G2, synthetic only, under the maintainer's 2026-12-15 G1-G3 synthetic authorization. **Trace:** V04 (TEL-004), V07 (TEL-007), V08 (TEL-008), S07c, S11a, F05, F06; REG-07, REG-11. **Status:** tested-pass locally. Not accepted; independent review is outstanding.

## Implemented (`src/cdos/health/`)

- `assess_source_health(source, window, profile, profile_status, profile_lookup_complete, mapping, binding_present, result, result_ref, events, test_evidence, cadence, late_threshold, declared_emitted) -> HealthAssessment`: pure (no I/O, clock or network) over an explicit UTC `HealthWindow` (at most 31 days) and a fixed reference time.
- **Seven independent axes**, each `yes | no | unknown | not_applicable` with a reason and evidence refs: documented (approved profile; not found only when the lookup was complete), applicable (ENG-011 eligibility), configured (identity resolved and connector binding), accessible, observed, adequate and tested (executed test evidence only). There is no overall score or healthy verdict.
- **Failure semantics:** denied, unavailable, invalid, cancelled, failed and not-queried results give `unknown` and never `no`. A complete zero result gives `observed: no` only for that exact scope and window. A partial result keeps an unknown count and `adequate: unknown`. Ineligible sources give `not_applicable` for access, observation, adequacy and test.
- **Observed metrics** come only from complete or partial results: count (or unknown), returned rows, first/last seen, and per-field completeness from ENG-013 outcomes (present, missing, null, empty, redacted, invalid, unmapped value). Only required fields count as defects; conditional and optional omissions are recorded without being treated as defects. Also: required-present ratio and unmapped native counts.
- **Time quality (F05):** invalid and ambiguous timestamps, missing event time, late (receipt minus event above an explicit threshold, 300 s default), receipt before event, unknown delay, duplicates (same normalized-event digest), stale against a declared cadence interval (`not_applicable` for event-driven sparse sources; `unknown` if the cadence or interval is undeclared or the result is partial), and dropped (only against a declared source counter). Staleness is inferred from absence only after a verified complete zero result for the scope and window; matches without source times, or a metadata-only result, give `unknown` (`last_seen_unknown`).
- `compute_coverage(tenant_id, population, truncated=, assessments=) -> Coverage`: the denominator is the eligible, resolved inventory sources. The numerator counts only `observed: yes` (adequate is counted separately). Not-observed, unknown, eligibility-unknown and ineligible are counted separately. There is no denominator when the inventory is absent or truncated, and no percentage when the denominator is absent or zero. `compute_coverage` takes an explicit `window`; assessments for any other window (start, end or reference time) are set aside as `window_mismatch` and their sources stay unknown. Cross-tenant and duplicate inputs are rejected.
- `seal_assessment` / `assessment_draft`: seals ENG-008 `assessment_output` evidence with profile/mapping/schema labels and full versions in the content (profile and mapping IDs, revisions and digests, OCSF version, evaluator `eng014-health-1`). The content has no generated IDs or wall-clock values, so replays produce equal digests.
- Fixtures: `fixtures/records/f05/time-quality-v1.json` (7 original synthetic records) and the hand-authored oracle `fixtures/expected/f05/time-quality-v1.json`. No migration.

## Executed checks (local, commit 6ab593e22eb5a6ba0a14b5d688e291ecd69493b1, rebased on origin/main 25204fb)

- `uv run --frozen pytest -q`: 908 passed, 0 skipped (PostgreSQL integration enabled). ENG-014 adds 41 unit tests (`tests/test_health.py`) and 1 integration test (`tests/integration/test_health_evidence.py`: seal, integrity, read-back, equal replay digest, tenant B denied on read and seal).
- `uv run --frozen ruff check .`: pass. `uv run --frozen mypy src` (85 files): pass.
- Environment: local macOS, Python 3.13.9 (deviation from pinned 3.13.18), PostgreSQL 16.16 pinned digest on 127.0.0.1:5550 with generated credentials outside the repo. Hosted CI is authoritative.

## Limitations

- Field completeness and time quality are measured over returned sample rows only, with no population inference.
- The configured and tested axes depend on caller-supplied facts (binding present, test evidence). They are not yet wired to persisted records.
- No job or worker path runs assessments yet; the integration test seals against a synthetic_noop job.
- Tests promote the harness profile and mapping in memory; the shipped revisions remain candidates.
- The F05 profile is event-driven, so the periodic-cadence cases use an in-test profile copy.
- Health axes are data-suitability facts, not detection efficacy, control effectiveness or compliance.
- Independent review is outstanding. Nothing here is accepted or certified.

## PR #23 review fixes

- Staleness no longer inferred without last seen unless a complete zero result is verified (reason `last_seen_unknown`).
- Coverage requires a single window; mismatched assessments are counted as `window_mismatch`/unknown.
- Unit run after the fixes: `pytest tests/test_health.py` 43 passed; `ruff check .` and `mypy src` pass. The full suite was not rerun for this round.
