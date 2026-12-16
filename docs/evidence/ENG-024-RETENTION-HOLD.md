# ENG-024 evidence: retention, hold and export for synthetic evidence

**Status:** bounded tested pass (automated local, targeted files), 2026-12-16. The full suite is verified by CI on the pull request. Independent review is outstanding; this is not acceptance.
**Trace:** S05 (S05a/b/c), S12 (S12a/d), S01 (cross-tenant), S04 (audit in the same transaction); TM-02, TM-13, TM-14; POL-02, POL-04, POL-08, POL-10; REG-05, REG-12. Depends on ENG-008 (evidence) and ENG-015 (findings reports).

## Implemented

- **Record classes** (`cdos.retention.models.RecordClass`): one class per evidence kind (`evidence_query_result_summary`, `evidence_normalized_event_sample`, `evidence_assessment_output`, `evidence_ai_inventory_snapshot`), `findings_report` (evidence kind `report`) and `audit_event`. A policy can document the audit class, but no disposition path deletes audit.
- **Versioned retention policies:** these are tenant-scoped. A records custodian proposes a version, and it takes effect only when a *different* custodian approves the exact policy digest.
  - Self-approval is denied by the service and by the `cdos_retention_approval_guard` trigger.
  - The latest approved version per class wins.
  - The effective period is the longer of the policy and the sealed ENG-008 retention label, so a policy can never shorten it.
- **Legal holds:**
  - Only a human records custodian can place or release a hold, and must give a closed-set reason code and a matter reference.
  - A hold's scope is either explicit items (up to 50) or a query scope (record class, job, sealed window) within one tenant. Query scopes also cover records sealed after the hold was placed.
  - Holds and their placed/released events are append-only. A released hold stays on record.
  - The sealed ENG-008 `legal_hold` flag also counts as held.
  - The database function `cdos_evidence_held` is the single definition of "held", used by both the service and the deletion guard.
- **Disposition:**
  - The dry-run plan classifies each record as `eligible`, `held`, `not_yet_eligible`, `unknown_class` or `chain_dependency` (a superseded version is kept while its successor exists) and changes nothing.
  - Execution is deny by default: no approved policy means no deletion. Each record is locked `FOR UPDATE` (through the definer function `cdos_lock_evidence`), and its hold state is re-read after the lock.
  - Each deleted record gets a tombstone carrying its record and content digests, the policy version, the eligibility time, the run ID, the reason `retention_expired`, and a tombstone digest. The tombstone is written together with its own audited decision and outcome.
  - Hold placement locks its targets `FOR KEY SHARE`, so a hold placed while a disposition run is in progress wins.
  - Proposal, approval and disposition share a transaction-scoped advisory lock per tenant and record class. Disposition takes it after the record's row lock and re-reads the effective policy, so a longer policy approved while a run is in progress is applied before any deletion.
  - The updated `cdos_evidence_record_guard` trigger allows `DELETE` only for a row that has a matching tombstone and is not held, for every role that fires triggers (superuser included). Runtime keeps no `DELETE` grant; deletion goes through `cdos_dispose_evidence`.
- **Export manifest:**
  - The manifest is tenant scoped and goes through the policy engine `EXPORT` grant (admin and evidence reviewer).
  - It lists evidence IDs, versions, record class, classification, digests, hold state and policy eligibility, plus disposed items with their tombstone digest. Disposed entries are excluded by the same clearance rule, using the classification kept on the tombstone.
  - Items above the requester's clearance are excluded as `above_clearance`. This always applies to restricted items, because no P1 role is cleared for restricted data.
  - No content or files are produced.
- **Audit:** every operation, including each denial, is written through `cdos_append_retention_audit` inside the same transaction. A failed audit write rolls back all of the operation's changes. The new role `records_custodian` holds no grants in `ROLE_GRANTS`, and the six new operations are authorized only by the retention service.
- **Migration** `20261216_0012_retention_hold` (revises `20261216_0010`, with a rebase-at-merge note because ENG-036 is taking 0011):
  - adds five tables, each with forced RLS, owned by `cdos_schema_owner`, runtime-only SELECT/INSERT and append-only triggers;
  - adds the definer functions described above and an audit insert policy limited to retention resource types.

## Executed checks

- `uv run --frozen ruff check .`: pass. `uv run --frozen mypy src`: pass (140 files after rebasing on `origin/main` at `93ffb4b`).
- `uv run --frozen pytest -q tests/test_retention.py tests/integration/test_retention_db.py` on pinned PostgreSQL 16.16 (local container, loopback, generated role passwords outside the repository; container and env file removed afterwards): **31 passed** (unit 14, integration 17), after the rebase and the review fixes.
- Before the rebase, the non-integration suite gave 1094 passed. The full suite with integration is verified by CI on the pull request, not locally.
- Migration: preflight, provision, upgrade to head, then downgrade one revision and upgrade again on pinned PostgreSQL 16.16.

| Case | Test |
|---|---|
| Hold blocks deletion; release then allows it; guard refuses superuser delete | `test_hold_blocks_deletion_and_release_allows_it` |
| Query-scoped hold covers later records | `test_query_scoped_hold_covers_matching_and_later_records` |
| Policy approved mid-disposition is applied (real lock wait) | `test_policy_approved_mid_disposition_is_applied` |
| Disposed entries above clearance excluded from export | `test_export_excludes_disposed_entries_above_clearance` |
| Hold after plan wins; hold placed mid-disposition wins (real lock wait) | `test_hold_placed_after_plan_wins`, `test_hold_placed_mid_disposition_wins` |
| Audit not deletable | `test_audit_records_are_not_disposable` |
| Cross-tenant denied | `test_cross_tenant_requests_are_denied` |
| Unauthorized role denied and audited | `test_unauthorized_roles_are_denied_and_audited`, `test_analyst_cannot_export` |
| Self-approval denied (service and database) | `test_self_approval_is_denied_in_service_and_database` |
| Restricted excluded from export | `test_export_excludes_restricted_and_lists_disposed` |
| Tombstones verify and are append-only | `test_tombstones_verify_and_are_append_only` |
| RLS and grants | `test_retention_tables_force_rls_and_restrict_grants` |
| Audit failure rolls back | `test_audit_failure_rolls_back_disposition_and_hold` |

## Production limitations

- **Not a regulatory recordkeeper.** Nothing here designates records under any regulation, and no records counsel or specialist has validated it.
- **No WORM storage** and no qualifying audit-trail or reconstruction architecture. Digests detect change; they do not make storage immutable. A database superuser or the schema owner can still alter data outside the service.
- **Synthetic only.** Retention periods are test values, not legal retention periods. No real customer records, telemetry or credentials are involved.
- Deletion removes the database row only. There is no secure media erasure, and backups, replicas and logs are not purged. Disposed content cannot be reconstructed; only the tombstone remains.
- No original-content reconstruction or readable regulatory production (S05d is not claimed). The export is a manifest of references and digests, not a production package.
- The disposition plan scans at most 500 records (the result is marked truncated beyond that); execution takes at most 50 IDs per run.
- Hold release needs one custodian, not two people. A superseded version is kept while its successor exists.
- Python 3.13.9 was used locally (the pinned 3.13.18 is not installed). No independent review.
