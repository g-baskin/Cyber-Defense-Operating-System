# ENG-017 evidence: authentication and cloud audit event families

**Status: bounded tested-pass (automated, local). Not accepted; independent review is outstanding.**
Trace: V01, V05, V06, V07 (explicit-unknown portion only), V08 (time portion), S07. Base commit: `cde3c48bf18ef7e53d5c1b3d41d9cf22b2bf12cc`.

## What is implemented

- Two original synthetic profiles. Both are r1 candidates with rights `cdos_original`, and both describe fictional products:
  - `synthetic-idp.authentication`. It covers actor vs target account, protocol, outcome
    (success/failure/unknown) with a conditional failure reason, MFA used and factor, client address,
    conditional session ID and relying application.
  - `synthetic-cloud.audit`. It covers the principal and its type, an assumed role and role session
    (both conditional), caller address, service, operation, operation kind, resource, region
    (conditional), request ID, outcome, response status and error code (both conditional), and event,
    receipt and ingestion time.
- Two mappings, both r1 candidates using the ENG-013 spec and engine. The closed transform set is
  unchanged.
  - `synthetic-idp.authentication.ocsf-authentication` maps to OCSF 1.10.0 `authentication` (3002).
    The target account maps to `user.uid` and the initiating account to `actor.user.uid`.
  - `synthetic-cloud.audit.ocsf-api-activity` maps to `api_activity` (6003). Ingestion time maps to
    `metadata.processed_time` and receipt time to `metadata.received_time`.
  - Both verify against the pinned subset. `catalog-manifest.json` sha256 is
    `9be5a7339182b6cdbc30c0c6047465354897647e01baf60a903cd859d03bcf19`.
- Engine changes (additive):
  - 18 new `SemanticRole` values.
  - `SUPPORTED_CLASSES` now includes `authentication` and `api_activity`.
  - `TimeSemantics.ingested_time` and `ingestion_delay_ms`: ingestion minus receipt, reported and
    never corrected.
  - `NormalizedEvent.subjects` (`SubjectRoles`). It keeps the actor and the target apart, keeps the
    native outcome, and has an explicit `unknown` list for documented context that was absent, null,
    empty, redacted or invalid.
- Fixtures (all synthetic, using documentation IPs and reserved domains). Each has a hand-authored
  expected output and a digest-pinned manifest.

  | Fixture | Records | Accepted | Quarantined |
  | --- | --- | --- | --- |
  | F02 authentication, tenant A | 6 | 5 | 1 |
  | F02 authentication, tenant B | 5 | 4 | 1 |
  | F03 cloud audit, tenant A | 6 | 5 | 1 |
  | F03 cloud audit, tenant B | 5 | 3 | 2 |
  | F04 annotated, authentication (tenant A) | 12 | 6 | 6 |
  | F04 annotated, cloud audit (tenant A) | 11 | 6 | 5 |

  The F04 cases are: conditional missing, required missing, explicit null (optional and required),
  empty (conditional and required), redacted (optional and required), malformed type, unmapped value,
  undeclared field and unknown enum value. Expected OCSF values are written as nested subsets, so no
  dotted OCSF path appears as a string.
- Scanner (ENG-009): `catalog_tokens()` exempts only tokens that exactly equal a profile ID, mapping
  ID or native field path declared in the digest-verified packaged catalog. A test proves that
  real-looking domains are still flagged.

## Executed checks (local macOS, Python 3.13.9, synthetic only)

- `ruff check .`: pass.
- `mypy src`: pass (57 files).
- `pytest`: 533 passed, 52 skipped. All skips are PostgreSQL integration tests; no database URLs
  are configured.
- `tests/test_normalize_eng017.py` checks each record's status and reasons, field outcomes, OCSF
  subset, absent attributes, subjects, time and unmapped paths against the expected files. It also
  tests:
  - actor/target separation;
  - outcome semantics;
  - separation of event, receipt and ingestion time;
  - explicit unknowns;
  - family mismatch quarantine;
  - determinism;
  - self-approval refusal;
  - array targets refused.
- `ruff format --check .` reports two pre-existing files outside this change
  (`migrations/versions/20261215_0001_tenant_resources.py` and `scripts/provision_database.py`).

## Limitations

- All four records are candidates only. Approval is exercised in memory in tests; nothing ships
  approved.
- Native conditions are prose and are not evaluated. An absent conditional field is an explicit
  unknown, never verified absence.
- `mfa.factor` and `resource.id` are retained but not projected, because the OCSF targets are
  arrays and the engine projects scalars only.
- Some projections lose meaning: denied and error both become Failure; describe becomes Read;
  step_up becomes Other. Native `legacy_token` and `federated` are reported as unmapped values.
- Redaction is recognised only by the `[REDACTED]` marker.
- Only tenant A has F04 cases.
- JSON only; the other formats are ENG-018.
- This is not live-vendor verification.
- The local run used Python 3.13.9, not the pinned 3.13.18; hosted CI is authoritative.
