# ENG-019 evidence: documentation version lifecycle

**Status: bounded tested-pass (automated, local). Not accepted; independent review is outstanding.**
Trace: V09, V12, S07 (S07b), S10 (S10a/S10b). Fixture: F08 (`fixtures/f08/`).

## What is implemented

`src/cdos/catalog/changes.py` is pure: no file, network or process access and no crawler. Snapshot
bytes are passed in by the caller.

- `SourceManifest` / `parse_source_manifest`: one documentation source per profile with the
  official URL, document version, editions, retrieval date, rights status, snapshot digest and
  review interval. Restricted rights, a non-HTTPS URL, open-license sources without an SPDX ID
  and unknown keys are rejected.
- `DocumentationSnapshot` / `load_snapshot`: a permitted local snapshot is a CDOS-authored
  metadata summary (`contains_vendor_text: false`) of at most 128 KiB. It is checked for its
  SHA-256, its rights (unknown rights are refused) and its manifest, profile and version identity.
- `import_change_candidate(catalog, manifest, snapshot_bytes, author)` returns a
  `ChangeCandidate`: a new catalog with one appended **candidate** profile revision, a
  `ProfileDiff` and an `ImpactReport`. The diff records fields added, removed or deprecated,
  changes to data type, semantic role and conditionality, other field details, product versions,
  editions, documented conditions, event-family deprecation, the base and candidate content
  digests, and whether the snapshot digest changed. An import with no change is refused.
- `approve_candidate` / `reject_candidate` reuse the ENG-010 `promote`/`reject` functions. The
  importer cannot approve its own candidate, and each decision appends a revision. Nothing
  promotes automatically.
- `rollback(catalog, profile_id, to_revision, author)` appends a new candidate that restores an
  earlier approved revision's content, which then needs review. History is never mutated, and a
  target that was never approved is refused.
- `stale_status(catalog, manifest, today)` reports these reasons: `no_approved_revision`,
  `source_newer` (the approved revision does not cite the manifest version and the manifest is
  newer), `snapshot_digest_changed` and `review_overdue`.
- `mapping_impact` runs `verify_mapping`, re-pinned to the candidate, on the approved revision
  in use of every mapping chain pinned to the profile. A newer pending candidate revision is
  checked and reported separately (`role`), so it cannot hide breakage of the approved one. For each mapping it reports `compatible` or
  `breaks`, the error code, the affected native fields, the mapping author to notify (a report
  entry, not a sent message) and whether the old pin becomes replay-only once the candidate is
  approved.
- `replay_catalog(catalog, mapping_id, revision, mapping_digest, profile_digest)` rebuilds the
  catalog prefix an earlier assessment used, after checking the recorded digests. It includes the
  profile revisions pinned by earlier mapping revisions, rejected candidates included. The ENG-013
  engine reproduces the original output from it. In the current catalog, the old mapping stays
  refused for new use.
- `CatalogErrorCode` gains `snapshot_invalid` and `no_change`. The catalog models, the approved
  directory and the schemas are unchanged, and no migration is needed.

## F08 fixtures

There are 6 source manifests and 4 snapshots for the fictional Synthetic Firewall:

- F08a: 1.2 adds `app_name`, deprecates `session_ref`, changes `bytes_to_dst` from integer to
  string and makes `src_port` required. The mapping breaks with `transform_incompatible`.
- F08b: a recaptured 1.1 snapshot changes the digest, and a manifest with a wrong digest is
  rejected.
- F08c: an unreviewed candidate.
- F08d: an import with unknown rights is rejected, and a reviewer rejection is recorded.
- F08e: rollback and replay.
- F08f: the 1.3 snapshot deprecates the event family.

## Executed checks (local macOS, Python 3.13.9, synthetic only)

- `tests/test_doc_lifecycle.py`: 27 passed.
- Full `pytest`: 708 passed and 71 skipped. The skips are PostgreSQL integration tests, which
  are not configured locally. `ruff check .` and `mypy src` (76 files) are clean, and
  `ruff format --check` passes on the changed Python files.

## Limitations

- Snapshots are hand-authored fixtures for a fictional product. No real vendor documentation was
  retrieved or summarised, and no live retrieval exists.
- For `metadata_only` sources the ENG-010 model forbids storing a snapshot digest on the record,
  so stale detection for them relies on the document version and date.
- Impact notification is a report field. Nothing is delivered to anyone.
- Approvals in tests are in memory. The shipped catalog stays candidate-only, and no revision was
  added to `approved/`.
- Event-family deprecation is flagged but does not retire the profile. Retirement stays a
  separate reviewed decision.
- Replay reconstructs only the referenced mapping and profile chains.
- Python 3.13.9 rather than the pinned 3.13.18. Hosted CI is authoritative.
