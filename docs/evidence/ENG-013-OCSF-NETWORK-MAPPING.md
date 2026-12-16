# ENG-013 evidence: versioned OCSF 1.10.0 network_activity mapping

**Status: bounded tested-pass (automated, local). Not accepted; independent review is outstanding.**
Trace: V05, V06, V08 (time portion), S07. Commit of record: `2e161c65ef8d1f2e48b21d9c176898b61530e366`.

## What is implemented

- `src/cdos/normalize/spec.py`: `verify_mapping(mapping, profile)` checks a declarative mapping
  against the digest-verified OCSF 1.10.0 subset. It checks the exact version, artifact commit and
  class (`network_activity`), the profile pin, that every target path exists and is a primitive,
  which targets are reserved (`class_uid`, `category_uid`, `type_uid`, `metadata.version`), whether
  each transform fits the native and target types, and that enum tables and constants are valid.
  Failures raise `MappingSpecError` with a stable code.
- `src/cdos/normalize/engine.py`: `normalize_record` / `normalize_records(record(s), *, catalog,
  mapping_id, mapping_revision, product_version, edition)` is a pure function. It uses
  `Catalog.require_approved`, so candidate, rejected, superseded, retired and unknown revisions
  are refused. It returns a `NormalizedEvent` with:
  - the OCSF event, emitted only when the record is accepted;
  - the `ValidationResult`;
  - the outcome for each field (mapped, not_projected, missing_required, missing_conditional,
    absent_optional, explicit_null, empty, redacted, invalid_type, invalid_value, unmapped_value);
  - the unmapped native paths, each with a reason;
  - event time and receipt time kept separately (original value, offset and where the offset came
    from, declared and observed precision, receipt delay);
  - observer, collector, source, destination and translation (NAT) roles, each kept separately;
  - the mapping id, revision and digest, the profile id, revision and digest, and the OCSF commit.
  An invalid record is quarantined with stable reasons and never coerced.
- Catalog model extension (ENG-010 contract, additive): an `ip_validation` transform,
  `FieldMapping.enum_map` and `MappingVersion.constants`. The schema in
  `schemas/catalog/mapping-version-v1.schema.json` was regenerated to match.
- Shipped candidates. None is approved, and each is listed in `catalog-manifest.json`
  (sha256 `778eecfe377832308459d06140cce2551de6863256525934fd436dcab478d10d`):
  - `synthetic-firewall.network-traffic.ocsf-network-activity` r1 (digest `a1b6d088…552d9c`),
    pinned to `synthetic-firewall.network-traffic` r1;
  - `cdos-harness.network-traffic` profile r1 (digest `69a07df1…24a5c`), which describes the
    ENG-009 F01 harness record format, with rights `cdos_original`;
  - `cdos-harness.network-traffic.ocsf-network-activity` r1 (digest `1a4985b5…3902`).

## Executed checks (local macOS, Python 3.13.9, synthetic only)

- `ruff check .`: pass.
- `mypy src`: pass (41 files).
- `pytest`: 347 passed, 18 skipped. The skips are PostgreSQL integration tests with no database
  URLs configured. 69 of the passing tests are ENG-013 tests in `tests/test_normalize.py` and
  `tests/test_normalize_f01.py`.
- F01: all 8 tenant-A and 5 tenant-B records go through the harness mapping after an in-memory
  promotion by a reviewer other than the author. Records the oracle marks valid or out-of-window
  map and fully validate. The invalid records are quarantined with exactly the oracle's reasons
  (invalid_timestamp, ambiguous_timezone, missing_required; the oracle's invalid_address is
  reported as invalid_value). Event time, offset, receipt delay, observer and collector, NAT
  presence, explicit-null nat and the unmapped vendor_extension all match the expected files.
- F04/F05-style cases: each of the field outcomes above, and the time reasons invalid timestamp,
  ambiguous timezone, timezone conflict, precision exceeding the declared precision, and
  receipt-before-event (reported, not corrected).
- Determinism: the same input and mapping give equal output. Self-approval is refused, and
  retired or superseded mappings are refused.

## Limitations

- These are candidates only. Approval was exercised in memory in tests; no approved mapping ships,
  and independent review is outstanding.
- Native conditions are prose and are not evaluated. An absent conditional field is reported,
  never treated as verified absence.
- The harness format has no session stage, so activity_id is the declared constant 0 (Unknown).
  severity, device type and direction are also declared constants.
- Translated (NAT) addresses, collector and storage values are retained as roles and are not
  projected.
- Redaction is recognised only by the CDOS marker `[REDACTED]`.
- `mypy .` across the repository stops early because mypy finds `tests/conftest.py` under two
  module names. This predates ENG-013; `mypy src` passes.
- The local run used Python 3.13.9, not the pinned 3.13.18. Hosted CI is the authoritative run.
- Outside ENG-013 scope: window, stale and duplicate evaluation (ENG-014/021).
