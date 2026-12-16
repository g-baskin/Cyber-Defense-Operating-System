# ENG-022 evidence: versioned detection-applicability assessment

**Status:** bounded tested pass (local). Independent review is still outstanding, so this is not acceptance. Roadmap update pending batch checkpoint; ROADMAP.md is not changed by this PR.
**Gate:** G3 synthetic work, authorized by the maintainer. **Trace:** ENG-022; DET-001 (P1 applicability portion); V13, S11 (S11a: no automatic pass from a mapping or ATT&CK), S01 (cross-tenant). Depends on ENG-020 (use cases) and ENG-021 (quality classes).

## What is implemented

`src/cdos/detection/applicability.py` (`eng022-applicability-1`) produces one sealed assessment per tenant. It is pure and deterministic, with no I/O or clock.

- **Inputs**
  - The tenant's reviewed scope: environments plus an inventory-completeness flag.
  - The ENG-020 use-case library.
  - The catalog.
  - The inventoried sources, each with its reviewed environments, its declared mapping revision and its ENG-021 `DataQuality` evidence.
- **Matching each required role.** Each required semantic role of each use case is matched to sources that meet all of these conditions:
  - eligible and resolved;
  - inside the use case's environments;
  - on an approved profile revision of the right event family;
  - with an approved mapping revision that projects the use case's OCSF attribute.

  The role's sample state comes from the ENG-021 classes as present over denominator. Records where a conditional field is decided not to apply are left out of the denominator. The resulting role states are `present_valid`, `partial`, `not_present_in_sample`, `not_projected`, `time_quality_insufficient`, `unknown` and `no_in_scope_source`.
- **Separate states per use case**
  - ATT&CK mapping: `mapped`, `inactive_technique` (with the ATT&CK replacement) or `unknown_technique`, against ATT&CK 20.1.
  - Data: `data_applicable`, `data_partial`, `data_insufficient`, `data_unknown` (always with a reason) or `not_applicable` (environment outside the reviewed scope).
  - Configured and tested: always `not_assessed`, because no configuration or test evidence exists in P1.

  The output never uses "detected", "covered" or "effective"; a test checks the wording.
- **Missing data is unknown, never absent.** A source that is not inventoried, has no quality evidence, or sits on an unapproved or unknown revision makes the state `data_unknown`. `data_insufficient` is used only when an in-scope approved source cannot provide a required role: the attribute is not projected, the role is not present in the sample, or the declared time semantics are below the use case's minimum.
- **Approved inputs only.** Only approved use cases and catalog revisions are used. Candidates need the explicit `allow_candidates` flag, which the output records, and each use case carries its own status.
- **Versions and digests.** The output records the evaluator version, ATT&CK version, OCSF version and ENG-021 classifier version. It also records digests of the library, scope, every catalog revision and each source's quality evidence, plus a digest of the whole assessment. Replaying identical inputs gives an identical digest.
- **Unknown denominators.** The source count is `None` when the inventory is incomplete. Excluded use cases are listed with the reason.
- No migration, persistence, API or dependency change.

## Tests (executed)

`tests/test_detection_applicability.py` has 17 tests:

- **Hand-authored two-tenant oracles** over F01, F02 and F03, using in-memory approved catalog revisions and use cases. All 35 use cases are checked per tenant.
  - Tenant A: 14 data_applicable, 18 data_partial, 2 data_insufficient, 1 not_applicable.
  - Tenant B: 29 data_partial, 2 data_insufficient, 4 not_applicable.
  - Per-role present/denominator counts were hand-counted from the records.
- **Unprojected attributes are insufficient.** `auth_factor` and `resource_identifier` are declared unmapped in the approved mappings.
- **States stay separate.** All 35 use cases are mapped, and configured and tested are `not_assessed`.
- **Revoked technique.** T1562.008 is reported as `inactive_technique`, replaced by T1685.002.
- **Missing data gives `data_unknown`, never insufficient**, for a missing cloud source, missing quality evidence, and a source pinned to a candidate revision.
- **Review fixes (PR #32):**
  - Digests sort every set before hashing. A subprocess replay under `PYTHONHASHSEED` 1, 2 and 12345 gives identical digests.
  - Each source names its exact mapping ID and revision. Two mapping chains with the same revision number resolve identically in both insertion orders. A missing ID (`mapping_not_declared`) or an unknown ID (`mapping_not_in_catalog`) gives unknown; no mapping is ever chosen implicitly.
  - A required field with only `unknown` observations gives `data_unknown` with reason `applicability_undetermined`. Mixed missing-and-unknown observations stay insufficient.
  - No oracle case changed: no fixture case has a required field with only unknown observations.
- **Other checks:** an incomplete inventory gives a `None` denominator; cross-tenant and duplicate sources are rejected; candidates need opt-in and are labelled; the wording guard holds for both tenants; and replay is deterministic, with digests that change when inputs change.

Local runs (macOS, Python 3.13.9; this deviates from the pinned 3.13.18):

- `ruff check .`: pass.
- `ruff format --check`: passes for the changed files. The three files already unformatted on `origin/main` were not touched.
- `mypy src`: pass, 134 files (after the review fixes).
- `pytest tests/test_detection_applicability.py`: 17 passed (after the review fixes).
- Before the review fixes, the full local suite gave 1087 passed, 111 skipped (PostgreSQL integration, no database configured) and 1 warning.
- **Full suite verified by CI:** after the review fixes, the full suite is not run locally. Hosted CI on PR #32 runs it and is authoritative.

## Limitations

- This is data suitability only. It makes no statement that any detection is configured, works or has been validated. Configured and tested stay `not_assessed`.
- Field quality is measured over the assessed sample rows only; nothing is inferred about the wider population.
- The use case's maximum clock skew is not measured. Only the declared timezone and precision are checked.
- Two use cases are `data_insufficient` in both tenants because the approved mappings do not project `auth_factor` (`mfa.factor`) or `resource_identifier` (`resource.id`).
- The use cases and catalog revisions are approved only in memory, inside the tests. The shipped library and profiles are candidates.
- Source environments and the tenant's reviewed scope are caller-supplied inputs. There is no persisted scope record or API yet.
- No independent review has been done. Hosted CI is the authoritative run.
