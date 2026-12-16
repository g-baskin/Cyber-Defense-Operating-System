# V03 catalog-first onboarding and audited decisions (WP6)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** V03, TEL-003, S04a/S04c, S01b; ENG-018, ENG-011, ENG-017, ENG-005
**Status:** tested in bounded scope. Not independently reviewed or accepted.

## What changed

- **Catalog-first path** (`cdos.onboarding.catalog_first`). For an inventory source, the pinned
  catalog profile is checked first: eligible source, complete lookup, matching profile ID and
  revision, approved review. Then the proposal is `catalog_documented` with the profile's native
  format narrowed to the sample formats it admits (JSON: JSON object or NDJSON; syslog: RFC 5424
  or RFC 3164; CSV; key-value). Otherwise it is `catalog_unknown` with a reason, and no format is
  proposed; the operator uses sample-first.
- **Catalog decisions** are human-only, UTC, with a reason. A confirm must pick a documented
  format; with two admissible formats and no sample the human must choose. A sample can only
  corroborate: a classified sample outside the documented formats, or a choice that contradicts
  it, is refused (`catalog_sample_mismatch`). Overrides stay on the sample-first path. An
  ambiguous or malformed sample is recorded by digest but never chooses the format.
- **Persistence and audit** (`cdos.onboarding.service`, migration `20261216_0017`): both paths are
  stored in `onboarding_decision` (append-only trigger, forced RLS, runtime role SELECT/INSERT
  only) through `AuditService.execute_mutation`: decision audited, row inserted, success outcome
  appended before commit. The decider is the server principal; a decision naming another actor
  is denied (`decision_actor_mismatch`); a catalog decision must pin a source in the caller's
  tenant at the same row version and profile (`source_pin_invalid`). Only tenant admins may record;
  analysts may list. The reason text never enters the audit envelope.
- Version 0.4.0 to 0.5.0 (new feature).

## Tests

- `tests/test_onboarding_catalog_first.py` (21): documented proposal, format coverage, five
  unknown-catalog cases that never propose a format, corroborating sample, eleven invalid
  decisions with stable codes, unclear samples, single-format default.
- `tests/integration/test_onboarding_decisions_db.py` (6, PostgreSQL 16.16): both paths persisted
  with decision and outcome audit rows, foreign tenant sees nothing and cannot pin a foreign
  source, impostor and analyst denied with audited reasons, stale pin refused, audit outage
  stores nothing, runtime role cannot update or delete.
- Existing ENG-018 sample-first tests still pass.

## Limitations

- No API route records decisions yet; the service is exercised by tests.
- Catalog lookup completeness is supplied by the caller.
- Local Python 3.13.9 (pin 3.13.18); hosted CI is authoritative. Independent review outstanding.
