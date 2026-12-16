# ENG-020: independent detection use-case requirements

**Executed 2026-12-16 UTC | Branch `feature/eng-020-detection-usecases` | Result: tested pass for the bounded scope below. Not independently reviewed or accepted.**

Traceability: ENG-020, DET-001 (requirement portion), KNOW-001, V12, V13 (requirement portion),
S10a, S11a. Maintainer authorized G3 synthetic work. Every use case is a **candidate**. Nothing
here claims that a detection exists, is configured, effective or tested.

## What was built

- `src/cdos/detection/usecases.py`: `DetectionUseCase`, a versioned, immutable, sealed
  (SHA-256 content digest) record with id, title, CDOS-authored objective, ATT&CK technique and
  sub-technique IDs, per-family data requirements (event family, OCSF class, semantic role,
  OCSF attribute, required or helpful, purpose), minimum time quality, applicability (ATT&CK
  platforms, environments, tenant-supplied conditions), limitations and review (author,
  reviewer, status).
- Validation: technique IDs must be current in the pinned ATT&CK 20.1 subset (revoked and
  deprecated IDs are rejected and the replacement is named); platforms must belong to a
  referenced technique; each family must map to its implemented OCSF class
  (network_traffic to network_activity, authentication to authentication, cloud_audit to
  api_activity); each attribute path must resolve through the pinned OCSF 1.10.0 class and
  nested objects; the digest must match.
- Lifecycle: candidate to approved or rejected, approved to retired. Each decision appends a
  sealed revision; the reviewer must differ from the author.
- `load_candidate_library()`, `parse_library()` (512 KiB bound), `summarize()`,
  `UseCaseLibrary.for_technique()` and `for_family()`.
- Packaged data `src/cdos/detection/data/cdos-detection-usecases-1.0.0.json`.

## Candidate library (1.0.0)

35 use cases, 37 distinct techniques. By family: authentication 13, cloud audit 17, network
traffic 6 (one use case spans authentication and cloud audit). By tactic (a use case can count
under several): persistence 15, privilege-escalation 11, initial-access 9, stealth 9,
credential-access 8, defense-impairment 7, command-and-control 2, discovery 2, exfiltration 2,
lateral-movement 2, collection 1, execution 1, impact 1.

Cloud logging impairment uses **T1685.002** (Disable or Modify Cloud Log). T1562.008 is revoked
in 20.1, and the cloud firewall use case uses T1686.001 instead of the revoked T1562.007.

AI operation: no use cases. The data model has no AI operation profile, semantic roles or OCSF
mapping (ENG-031), so four gaps are recorded instead: unapproved tool call, self-approval
attempt, unapproved model egress and untrusted retrieval.

## Checks

`uv run --frozen pytest tests/test_detection_usecases.py`: 22 passed. These tests cover every
packaged use case validating, required roles existing in a catalog profile of the family,
unknown and revoked techniques, invalid or wrong-class OCSF attributes, an unimplemented family,
platform scope, digest tampering, pinned versions, self-approval, transitions, immutability and
determinism. Full-suite ruff, mypy and pytest results are in the pull request.

## Limitations

- These are requirements, not rules. ENG-022 owns assessment against reviewed sources and the
  sufficient/deficient/unknown/not-applicable outcomes; ENG-038 owns coverage states.
- Several use cases depend on request parameters, geolocation or tenant lists that the
  synthetic profiles do not carry. Each one records this as a limitation.
- The objectives and limitations were written by CDOS from ATT&CK IDs and names only. No
  independent review has confirmed their provenance or quality.
- Python 3.13.9 was used locally instead of the pinned 3.13.18.
