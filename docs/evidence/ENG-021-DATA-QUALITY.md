# ENG-021 evidence: data quality and source ownership across event families

**Status:** bounded tested pass (local). Independent review is still outstanding, so this is not acceptance.
**Gate:** G3 synthetic work, authorized by the maintainer. **Trace:** ENG-021; TEL-004, TEL-005, TEL-007, TEL-008, TEL-011; V04, V05, V06 (replay), V07, V08, V11; S01 (cross-tenant), S07 (versioned profile provenance). No threat ID beyond the existing V/S trace was added.

## What is implemented

- **Closed condition language** (`src/cdos/catalog/conditions.py`). Leaves are `equals`, `in` and `exists` over documented native paths. They combine with `and`/`or`, up to depth 3, at most 8 branches and at most 20 `in` values. There is no negation, regex, function or cross-profile reference.
  - Evaluation uses Kleene three-valued logic. A referenced value that is absent, null, empty, redacted, invalid or not documented for the edition gives `unknown`, never `false`. Types must match exactly, so `true` never equals `1`.
  - Each rule has a mode: `exact` (if and only if), `necessary` (false means not applicable) or `sufficient` (true means applicable).
  - A profile is rejected for an unknown field, a self-reference, an incomparable field type, a value type mismatch, an undocumented enum value, a depth overflow, or a rule on a non-conditional field.
- **Profile model.** `NativeField.applicability_rule` is optional and left out of serialization when absent, so r1 bytes and content digests are unchanged.
- **New candidate revisions (r2)** are appended as immutable revisions; r1 is not mutated:
  - `synthetic-idp.authentication` r2: `failure_reason` applies exactly when `result=failure`; `mfa.factor` exactly when `mfa.used=true`; `session_id` only when `result=success` (necessary).
  - `synthetic-cloud.audit` r2: `response.error_code` applies exactly when `outcome in [denied, error]`; `principal.assumed_role` and `principal.session_id` are each sufficient for the other (`exists`).
  - Both mappings get an r2 candidate repinned to the r2 profile. The `principal.type` enum has no `assumed_role` value, so the assumed-role condition is expressed through the role/session pair.
- **Normalizer.** For each conditional field that has a rule, the normalizer records `applicability` (`applicable`, `not_applicable` or `unknown`). Acceptance and quarantine semantics are unchanged.
- **Classification matrix** (`src/cdos/health/quality.py`, `eng021-quality-1`).
  - Per field per record: `present_valid`, `missing_required`, `missing_conditional_applicable`, `missing_conditional_not_applicable`, `absent_optional`, `explicit_null`, `empty`, `redacted`, `invalid_type`, `invalid_value`, `unmapped_value`, `unknown`.
  - Per record for time: event time `valid`, `invalid` or `ambiguous_tz`, plus the flags `late`, `receipt_before_event`, `receipt_delay_unknown`, `ingestion_delay_unknown` and `duplicate`.
  - Staleness belongs to a source over a window and stays in `TimeQuality.stale`, using the existing cadence rule.
- **Health evaluator** (`eng021-health-2`; `eng021-health-3` from 2026-12-16 adds the
  `last_seen_outside_window` freshness reason, see [S04d timing](S04D-TIMING.md)).
  - A conditional field missing where its rule decides it applies now counts as a defect, so adequate becomes `no`.
  - The output carries per-field class counts, event-time class counts and time-flag counts.
  - `HealthAssessment.owner` (`OwnerReference`) states unassigned explicitly and is ready for ENG-015.
- **Owner view** (`src/cdos/inventory/owners.py`, V11) joins sources to their current owners. Each source is `assigned`, `unassigned` or `owner_unresolved`.
  - Owner history is visible only to roles that the deny-default policy engine permits for `source_owner_history`, which in P1 is the tenant admin. For anyone else it is `None` (withheld), never an empty list.
  - The view rejects cross-tenant inputs, an expired principal and history sequence gaps. It also reports whether the latest history entry agrees with the current owner. History that the caller did not supply for a source is reported as `not_loaded`, with agreement unknown (`None`). That is distinct from `withheld`, and from an explicitly supplied empty history.
- No migration and no persistence change.

## Tests (executed)

`tests/test_quality_eng021.py` has 45 tests:

- **Hand-authored per-record and per-field oracles** for F02 authentication (tenants A and B), F03 cloud audit (tenants A and B) and F04 annotated authentication and cloud audit (tenant A), with hand-counted `unknown` totals of 7, 7, 12, 9, 16 and 23.
- **Constructed records** cover an applicable missing conditional field (defect, adequate `no`), late, receipt-before-event, duplicate, and the cloud sufficient rule.
- **r1 replay.** The r1 records are byte-identical and carry no rules. r1 normalization gives the same status, quarantine, OCSF event and outcomes as r2. A conditional field missing under r1 classifies as `unknown`.
- **Condition language.** Invalid references, the closed grammar, all bounds, the depth boundary, three-valued truth tables and the rule-mode tables.
- **Owner view.** Admin sees history; analyst gets it withheld; evidence reviewer is denied; cross-tenant, expired-principal, history-gap and foreign-entry cases are rejected.

Existing tests changed: the ENG-017 helper now replays from the r1 baseline, and the ENG-014 test asserts the new evaluator version.

Local run (macOS, Python 3.13.9; this deviates from the pinned 3.13.18):

- `ruff check .`: pass.
- `ruff format --check`: passes for every changed file. Three files that this branch did not touch (`migrations/versions/20261215_0001_tenant_resources.py`, `scripts/provision_database.py` and `tests/integration/test_tenant_database.py`) were already unformatted on `origin/main` and were left alone.
- `mypy src`: pass, 105 files.
- `pytest` after rebasing on `origin/main` 8fdab2f: **1013 passed, 104 skipped**. The skips are the PostgreSQL integration tests, because no database URLs were configured.

## Limitations

- Completeness and classification cover the returned sample rows only. Nothing is inferred about the wider population.
- Prose conditions that record content cannot decide stay without a rule, and a missing value for them classifies as `unknown`. These are auth `actor.user_id` and cloud `region` and `response.status`.
- The r2 profiles and mappings are candidates. Tests approve them in memory only; there is no reviewed approval yet.
- F04 annotated fixtures exist for tenant A only; tenant B is covered by F02 and F03.
- The owner view is a pure function over records the caller has already read under tenant scope. There is no new API route or audit event for it yet.
- No independent review has been done. Hosted CI is the authoritative run.
- Roadmap update pending batch checkpoint: ROADMAP.md is updated by the coordinator's separate batch chore PR, not by this PR.
