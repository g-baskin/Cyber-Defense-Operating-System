# ENG-008 evidence and records contracts verification

**Executed 2026-12-16 UTC | Commit `f3c19a81586ac944e62f34b4281fbecd2471608a` | Result: tested pass for the bounded synthetic scope.**

Traceability: ENG-008; V10 (contract portion only), S04b/S04c, S05b/S05c, S07d, S12a, F11 fixture cases;
REG-04/05/07/12; POL-04/08/09/10; TM-07/09/10/13/14. Maintainer (g-baskin) authorized G1-G3 synthetic-only
work. Independent security review has not been performed. This is not G1 completion or acceptance.

## Implemented boundary

- Migration `20261216_0005` (down_revision `20261216_0004`): tenant-scoped `evidence_record` with
  enabled and forced RLS; runtime grant SELECT/INSERT only; nothing for `cdos_audit_append` or PUBLIC.
  Closed kind, classification, retention class and redaction state sets; content JSONB object
  with a 32 KiB `jsonb::text` defense-in-depth ceiling (2x the authoritative 16 KiB canonical-JSON
  limit enforced in Python, covering JSONB separator spacing); UTC window at most 31 days; digest format checks; linear version chain
  (`uq_evidence_record_supersedes`, same-tenant self foreign key). A trigger rejects every UPDATE and
  DELETE and checks that a new version directly follows a same-kind predecessor.
- `src/cdos/evidence/models.py`: `EvidenceDraft` (no tenant, actor, digest or seal-time fields),
  bounded content (depth, list, string, size; no floats; raw-log keys such as `raw` and `payload` are
  rejected), `SealedEvidence` with a SHA-256 canonical-JSON content digest and a record digest over the
  full label, `verify_integrity`, role clearance ceilings (admin/reviewer confidential,
  analyst/worker internal, catalog reviewer public; nobody restricted), and the export request/manifest.
- `src/cdos/evidence/redaction.py`: ordered rules on dotted paths with `*`; the closed transforms are
  drop, mask and HMAC-SHA256 with a tenant salt looked up by reference (drop beats hash beats mask).
  Output is deterministic, each application is recorded (path, rule, transform, field classification),
  and a missing or short salt fails closed.
- `src/cdos/evidence/service.py` `EvidenceService`:
  - `seal`: CREATE through `AuditService.execute_mutation`. It checks clearance, the in-tenant job and
    the supersession, and the insert commits only after its success outcome is appended.
  - `read`: EVIDENCE_READ through `execute_read`, with not-found, clearance and integrity prechecks.
  - `export_manifest`: EXPORT. It denies cross-tenant scope, a ceiling above clearance, unknown IDs,
    delete-after-export (held items give `legal_hold_active`, others `deletion_not_supported`) and
    integrity failures, and excludes items above the ceiling.
  - `request_deletion`: always denied and audited.
  - Callers get a uniform `EvidenceDenied`; reasons appear only in the protected audit trail.
- `src/cdos/audit/service.py`: optional side-effect-free `precheck` on `execute_read`/`execute_mutation`
  (a returned reason is an audited denial; an exception fails closed), plus the evidence audit reasons.
  No new SECURITY DEFINER function or audit grant was added.

## Executed checks

`ruff check .`, `mypy src` (50 files) and `pytest` passed: 432 tests, integration not skipped,
including 42 unit tests in `tests/test_evidence.py` and 12 integration tests in
`tests/integration/test_evidence_records.py`. The pinned PostgreSQL 16.16 image passed preflight and
provisioning, and the `alembic upgrade head`, `downgrade -1`, `upgrade head` round trip succeeded.
The environment deviated from CI: Python 3.13.9 and uv 0.9.13, with `--frozen` used because the local
uv rejects `--locked`. Three files from main already fail `ruff format --check`; they are unchanged.

## Limitations

- No file export, retention expiry, deletion, or hold placement and release (all ENG-024). The hold
  flag is sealed, so changing it needs a new linked version.
- No report generation or replay, so V10 is blocked (ENG-015).
- Salt provision and rotation are synthetic. Digests detect change but are not independent integrity
  checkpoints or WORM storage, and no records-compliance claim is made.
- A superuser can bypass the trigger (as in the tamper test), and integrity verification detects that.
  Prechecks read evidence before the decision is audited, but no data is returned unless both
  audit records are written.
- The seal job check confirms the job exists in the tenant but not its status or lease. Binding sealing
  to the worker is future work (ENG-012/015).
