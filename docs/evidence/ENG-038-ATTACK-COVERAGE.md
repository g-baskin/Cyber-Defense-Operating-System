# ENG-038 evidence: ATT&CK technique assurance, Navigator layer and rule metadata

**Status:** bounded tested pass (local). Independent review is still outstanding, so this is not acceptance. Roadmap update pending batch checkpoint; ROADMAP.md is not changed by this PR.
**Gate:** G3-ext synthetic work, authorized by the maintainer. **Trace:** ENG-038; DET-002 (telemetry-adequate, configured and tested states), DET-003 (metadata portion only); V13, S11 (no coverage claim from a mapping or telemetry alone), S01 (cross-tenant). Depends on ENG-020 (use cases) and ENG-022 (sealed applicability assessments).

## What is implemented

- **Per-technique view** (`src/cdos/detection/coverage.py`, evaluator `eng038-coverage-1`). It is built from one sealed ENG-022 assessment per tenant against ATT&CK Enterprise 20.1. It rejects an unsealed assessment (`assessment_unsealed`) and any other ATT&CK version (`unsupported_attack_version`). Each technique or sub-technique named by an assessed use case gets separate states:
  - ATT&CK status (`current`, `revoked`, `deprecated`, `unknown`) and mapping (`mapped`, `inactive_mapping` with the ATT&CK replacement, `unknown_technique`).
  - Telemetry: `telemetry_adequate`, `telemetry_partial`, `telemetry_unknown`, `telemetry_insufficient` or `not_applicable`. The best use-case state wins, in that order, and the per-use-case states are kept alongside.
  - Configured and tested: always `not_assessed` in P1.
  - Assurance: `established` only with adequate telemetry plus configuration and test evidence. That is unreachable in P1, so every technique is `not_established` with its gaps listed.
- **Denominators.** The summary gives `telemetry_adequate_of_mapped` as numerator over mapped current techniques. The denominator is `null` when the tenant inventory is incomplete. Unlisted techniques are unknown, not absent; a parent is never filled in from its sub-techniques.
- **Revoked and deprecated techniques** are listed as inactive with their replacement. Their telemetry is never moved to the replacement, and they are left out of the denominator and the layer techniques.
- **Navigator layer** (`src/cdos/detection/layer.py`). It is written independently against the layer format 4.5 prose specification, with no Navigator code, schema or sample layer copied. Scores are telemetry suitability only (adequate 3, partial 2, insufficient 1; unknown and not applicable are unscored). The layer metadata carries the note "Not a coverage claim: configuration and testing are not assessed", the CDOS digest, the applicability digest, the ATT&CK version, the tenant and the inactive techniques. `validate_layer` checks a closed property set and types and names the offending path.
- **Rule metadata** (`src/cdos/detection/rule_metadata.py`). It is a Sigma-compatible metadata subset per use case: title, deterministic UUIDv5 id, status `unsupported`, description and sorted `attack.tNNNN[.nnn]` and tactic tags, plus required data roles. `executable` is always false. There is no logsource, detection or condition, and nothing is compiled, deployed or run.
- **API.** Two read-only routes: `GET /api/v1/coverage` (the view) and `GET /api/v1/coverage/layer` (the validated layer). The tenant comes only from the verified principal, and the store has no way to address another tenant. Reads are audited as resource `assessment`, operation `read`. Another tenant's view, or a reader returning the wrong tenant's view, answers the same `not_found` as an absent tenant. Roles without `assessment` read get an audited 403, and an unconfigured store gives 503. The reserved `/api/v1/coverage` extension point is removed; with ENG-023d's findings and health routes no endpoint remains reserved. `docs/api/openapi-v1.json` is regenerated, and the workspace route count is 28 (main's 26 plus 2, printed from the generated OpenAPI).
- No migration, persistence or dependency change.

## External format references

| Format | Version | Source | License | Pin |
| --- | --- | --- | --- | --- |
| ATT&CK Navigator layer format | 4.5 (Navigator v5.3.2) | https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md | Apache-2.0 (repository) | spec doc sha256 `e3472d18187579e6fc119b26f7d53852a03d3d5d0d91a3eaa73357ac36b841b4`; spec directory commit `db05f442e84038f967b082a82d7ccfa77b7593c7` (2025-10-28). No JSON schema is published, so none is vendored. |
| Sigma rules specification | 2.1.0 | https://github.com/SigmaHQ/sigma-specification | Public domain | `sigma-rules.md` sha256 `18399891c83d28ef41d39cb346d153686d9c276b7d053ef826744b56c6f3791d`; `sigma-tags.md` sha256 `762b7ee8b8abe445ed38e88516dbc2cd41afea26e7bbbc7a4b1097c945f4e9ae` |

Only property names and tag conventions are used. No rule content or sample files are copied.

## Tests (executed)

`tests/test_attack_coverage.py` has 44 tests (counting parametrized cases):

- **Hand-authored per-technique oracles.** Tenant A spot-checks 9 techniques (for example T1078.004 adequate, T1110.003 partial, T1621 insufficient, T1021.001 not applicable). Tenant B spot-checks 7 (for example T1021.001 partial, T1133 not applicable). They were derived from the ENG-020 technique lists and the ENG-022 data states.
- **Summary counts.**
  - Tenant A: 18 adequate, 14 partial, 2 insufficient, 3 not applicable; 18/37 adequate of mapped.
  - Tenant B: 30 partial, 2 insufficient, 5 not applicable; 0/37.
  - In both tenants nothing is configured, tested or established.
- A partial inventory gives a `null` denominator. Listed techniques are exactly the ones the use cases name.
- **Revoked technique.** T1562.008 becomes `inactive_mapping` with replacement T1685.002. The replacement is not listed, the denominator is 0, the layer has no techniques, and the metadata names the replacement.
- An unsealed assessment and a different ATT&CK version are rejected.
- **Determinism.** Rebuilding the view and reversing the source order give an identical view, digest, layer and rule metadata.
- **Layer validation.** Both tenants' layers validate, including after a JSON round trip, and carry the digests, the note and the expected scores. 17 malformed variants and a non-object layer are rejected by property path.
- **Rule metadata.** Every record is non-executable with status `unsupported`, the sigma keys are exactly the subset, and tags are well formed and sorted. A revoked technique yields no tag and is listed as inactive.
- **Wording guard.** No "covered", "detected" or "protected" appears in either tenant's view, layer or rule metadata.
- **API.** Reads are audited in the caller's tenant for admin, analyst and worker. The layer endpoint output validates. Cross-tenant answers equal the absent-tenant 404 on both routes. A leaky reader is still refused, disallowed roles get an audited 403, unconfigured gives 503 and anonymous gives 401. A duplicate tenant in the store is rejected.

Local runs (macOS, Python 3.13.9; this deviates from the pinned 3.13.18):

- `ruff check .`: pass.
- `ruff format --check` on the changed files: pass. The three files already unformatted on `origin/main` were not touched.
- `mypy src`: pass, 157 files (after rebasing onto main with #36, #38, #39 and #41).
- After the rebase onto #43, #44 and #45: `ruff check .` pass, `mypy src` pass (169 files), OpenAPI check pass, `pytest tests/test_workspace_api.py tests/test_attack_coverage.py`: 86 passed.
- `pytest tests/test_attack_coverage.py tests/test_workspace_api.py tests/test_detection_applicability.py`: 103 passed (44 of them ENG-038).
- After the rebase onto #36, #38, #39 and #41: `pytest` on test_attack_coverage, test_workspace_api, test_repository_artifacts, test_findings_health_api, test_ai_assurance_api and test_release_assurance (including the repository traceability check): 151 passed. The OpenAPI check passes.
- **Full suite verified by CI:** the full suite is not run locally. Hosted CI on the PR runs it and is authoritative.

## Limitations

- This is telemetry suitability only. It makes no statement that any detection is configured, enabled, works or has been validated. DET-002's enabled, tested positive/negative and outcome-verification states are not implemented, and assurance cannot be established in P1.
- Field quality is measured over sample rows only (ENG-021 via ENG-022), with no population inference.
- Only techniques named by an assessed use case appear. Every other ATT&CK technique is unknown, not absent.
- The layer is validated structurally against the 4.5 prose specification. It has not been loaded in ATT&CK Navigator.
- Rule metadata is a partial Sigma subset, not a usable Sigma rule. DET-003's rules, fixtures and rollback plans remain future work.
- The API store is server-configured from sealed assessments in memory, with no persistence. Use cases and catalog revisions are approved in memory, inside the tests only.
- No independent review has been done. Hosted CI is the authoritative run.
