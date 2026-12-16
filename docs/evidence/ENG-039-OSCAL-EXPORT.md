# ENG-039: evidence-linked control assessments and OSCAL assessment-results export

**Executed 2026-12-16 UTC | Branch `feature/eng-039-oscal-export` | Result: tested pass for the bounded scope below. Not independently reviewed or accepted.**

Traceability: ENG-039 (second part), GRC-001, AI-002 (mapping portion), S01, S07, S11;
REG-01, REG-07, REG-11. Maintainer-authorized G3 synthetic work. Synthetic data only, read-only.
Nothing here is a certification, attestation, audit opinion or statement that any control is
implemented, effective, satisfied or compliant.

## What was built

- `src/cdos/compliance/evidence_links.py`: `EvidenceLink` (evidence ID, record digest, CDOS
  evidence type). `verify_links` reads through the tenant-scoped evidence store (forced RLS) and
  rejects the whole assessment if any link fails, using fixed codes and never echoing IDs or digests:
  `evidence_unavailable` (missing, or another tenant's: one code, so there is no oracle),
  `evidence_not_sealed` (content or record digest no longer recomputes), `evidence_digest_mismatch`,
  `evidence_kind_mismatch` (test evidence types must be sealed `assessment_output` records),
  `duplicate_evidence`, and more than 200 links. `assess_linked_evidence` reuses the existing ENG-039
  mapping assessment and reports per control:
  `evidence_verified` (verified **test-backed** evidence only), `evidence_linked` (verified but
  not test-backed), `unknown` (mapped, no evidence), `not_assessed` (no eligible mapping) or
  `not_applicable` (human decision).
- `src/cdos/compliance/oscal.py`: deterministic OSCAL 1.2.3 assessment-results document (the model
  version of the pinned oscal-content v1.6.0 catalogs). There is one result per framework. Control IDs
  follow the pinned catalogs (`AC-2(1)` becomes `ac-2.1`; CSF labels are unchanged). Each
  observation references evidence by `urn:uuid:<id>` plus its record and content digests, never its
  content. Each finding carries the CDOS status in property `evidence-status` (namespace
  `urn:cdos:ns:oscal:1`) and the remark "Not a certification; not independently reviewed.". The
  metadata properties are `data-scope=synthetic`, `certification-claim=none` and
  `independent-review=not-performed`. UUIDs are v5 values derived from fixed inputs, keys are
  sorted, and timestamps come from the configured evaluation time.
- `src/cdos/compliance/export.py`: `ComplianceExportService` over server-configured
  `ComplianceAssessmentConfig` records (tenant, links, scope, evaluation time). It returns nothing
  for another tenant's assessment, a missing assessment or evidence above the caller's clearance.
- `GET /api/v1/compliance/assessment-results?assessment_id=<uuid>`: uses the existing workspace
  bearer identity, policy and protected audited read (operation `export`, new resource type
  `compliance_assessment` for tenant admin and evidence reviewer only). A missing assessment and
  another tenant's assessment both answer 404 `not_found`; a rejected link answers 409
  `evidence_link_rejected`; an analyst gets 403. Only `assessment_id` is accepted as a query
  parameter. `docs/api/openapi-v1.json` is regenerated (16 `/api/v1` paths).

## Official schema

`tests/oscal/oscal_assessment-results_schema-1.2.3.json` is an unmodified copy of the OSCAL
v1.2.3 release asset `oscal_assessment-results_schema.json` (usnistgov/OSCAL, tag object
`a504f40b…`). SHA-256 `4034e2032332dbf597e59e0646ec16c2c31df992962490371e91f47b219ff42c` matches
the published asset digest. It is US public domain and CC0 1.0 worldwide (repository LICENSE.md),
with NIST acknowledged. The file is test-only and not shipped. `tests/oscal_schema.py` checks
the digest and validates with jsonschema Draft 7 and its format checker. At load time it
translates the one `TokenDatatype` pattern (`\p{L}`/`\p{N}`), which Python `re` cannot compile, to
an equivalent `re` expression. Details are in `tests/oscal/NOTICE.md`.

## Tests and results

- `tests/test_compliance_oscal.py` (23 tests):
  - verified versus linked versus unknown versus not assessed;
  - cross-tenant links rejected exactly like a missing link;
  - digest mismatch, tampered or relabeled ("unsealed") evidence, kind mismatch and duplicates;
  - one bad link rejecting the whole assessment;
  - OSCAL ID mapping and the vendored schema digest;
  - schema validity for four variants, with invalid documents detected;
  - no `satisfied` state, and limitations present;
  - observations referencing evidence by ID and digest;
  - deterministic output that is independent of link order;
  - API audit rows, tenant 404, role 403, query validation, 409 on a rejected link, clearance
    withholding, and failing closed when the service is unconfigured.
- `tests/integration/test_compliance_export_db.py` (1 test, pinned PostgreSQL 16.16 container): real
  sealed evidence under RLS. It checks a valid export, the uniform 404 for another tenant, 409 for
  an A-tenant link to B's evidence, and audit rows for the allowed, failed and denied reads.
- Post-rebase local run (commit `6bd063d`): `ruff check .` pass; `mypy src` pass (128 files);
  `pytest` **1233 passed, 0 skipped** (integration enabled).

## Limitations

- OSCAL requires each finding target to have state `satisfied` or `not-satisfied`. CDOS always
  writes `not-satisfied` with reason `other` and a remark that no determination was made, and puts
  the real CDOS status in the namespaced `evidence-status` property. Consumers may still read
  `not-satisfied` as a failure. **This encoding needs maintainer review.**
- There is no assessment store: assessments (links, scope, evaluation time) are server-configured
  in memory, and there is no API or persistence to create or change them.
- The packaged mapping is still a candidate. Statuses other than `not_assessed` appear only when an
  assessment explicitly allows candidate mappings, and they are then marked `mapping-status=candidate`.
- `evidence_verified` means the linked evidence is intact and test-backed. It says nothing about
  the control itself. The test types are a fixed list, and kind compatibility is a fixed table.
- Finding target IDs follow catalog conventions (`<id>_obj` for SP 800-53, `<id>_statement`
  for CSF). They are not checked against each catalog part.
- Schema validation is test-time only (jsonschema is a dev dependency), with the documented
  regex translation.
- The local run used Python 3.13.9 (pinned 3.13.18); hosted CI is authoritative. Independent review
  has not happened.
