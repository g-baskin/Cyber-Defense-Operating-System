# ENG-036 evidence: case and investigation model

**Status:** bounded tested pass (automated local), 2026-12-16. Independent review is outstanding; this is not acceptance.
**Trace:** AGT-002 (synthetic portion), TEL-010; V10; S01, S04, S06, S12. Depends on ENG-008 (evidence), ENG-015 (findings), ENG-020 (use cases), ENG-033 (agent registry). Synthetic, read-only toward sources, model-disabled; nothing executes.

## Implemented

- **Alerts** (`security_alert`): synthetic, each tied to an ENG-020 detection use case and one of that use case's ATT&CK techniques, with sealed evidence citations.
- **Cases** (`investigation_case`): title and severity. Status (open, investigating, closed, reopen) and owner are derived from the append-only timeline. Closing requires a confirmed verdict.
- **Links** (`case_link`) to alerts, findings and evidence (evidence links store the content digest).
- **Timeline** (`case_timeline_event`): append-only, sequence-numbered, with actor kind human or agent. There is no free-text note field.
- **Verdicts** (`case_verdict`, `case_verdict_review`):
  - Fields: determination (true_positive, benign_true_positive, false_positive, inconclusive), confidence (low, medium, high), a rationale summary of 20 to 500 characters on one line, and 1 to 20 evidence citations.
  - The rationale guard rejects reasoning-capture markers (step-by-step text, think tags, "chain of thought") and blanket conclusions ("secure", "no threats", "confirmed compromise"). There is no field for free-form reasoning.
  - Every verdict starts `proposed`. Exactly one review (confirm or reject) is allowed, by a human principal who is not the author. The service checks this, and a database trigger blocks self-review.
  - Agent runtime identities can only propose, through an approved ENG-033 agent definition whose tenant scope includes the tenant. Policy grants them no update.
- **Evidence chain:** every citation is checked inside the transaction for the same tenant (RLS), a sealed record, `verify_integrity`, and the cited digest.
- **Question library** (`cdos.cases.questions`, v1.0.0): 5 questions, each mapped to ATT&CK data components, an event family and required OCSF fields. `mapping_errors` checks every field against the ENG-020 use cases for the technique.
- **Answers** are `evidence_supported` (evidence required), `unknown_data_unavailable`, or `no_matching_activity_complete_zero`. The last is accepted only with a sealed assessment whose observed axis is a complete zero for the question's event family.
- **Service** (`CaseService`): the policy decision, the change and the protected audit (`cdos_append_case_audit`, a narrow definer function) happen in one transaction. An audit failure rolls the change back, and denials are committed with their audit row.
- **Redaction:** reads below confidential clearance drop actors, authors and reviewers and mask the owner label, using ENG-008 `redact`.
- **Export:** the canonical case document (no generated IDs or wall-clock times; verdicts by ordinal, evidence by digest) is sealed as ENG-008 evidence kind `report` at the requested classification. The canonical digest is computed after redaction.
- **Migration** `20261216_0011_cases` (revises `20261216_0010`): seven tables with forced RLS, runtime SELECT/INSERT only, and append-only triggers. Policy and audit gain the `case` resource type: admin create, update, assess, read and export; analyst assess and read; reviewer read and export; runtime worker assess and read.

- **Review fixes (PR #37):**
  - Every cited record is checked against the caller's evidence clearance (`clearance_for`) before its content is inspected. An above-clearance citation gets the same `evidence_not_verified` response as a missing record, so nothing leaks, including complete-zero state.
  - Case mutations take a row lock through the narrow definer function `cdos_lock_case` (the runtime role has no UPDATE) before reading state and allocating timeline sequences.

## Executed checks

- After the review fixes, rebased on #32: ruff pass, mypy pass (143 files), cases unit and integration tests **26 passed** (19 unit, 7 integration, including concurrent mutations and above-clearance citations).

- `uv run --frozen ruff check .`: pass. `uv run --frozen mypy src`: pass (131 files).
- `uv run --frozen pytest -q` with PostgreSQL integration enabled: **1233 passed, 0 skipped** (one StarletteDeprecationWarning from the ENG-023a API tests). New: `tests/test_cases.py` (19), `tests/integration/test_cases_db.py` (5).
- Migration: preflight, provision, upgrade, downgrade to 0010 and upgrade again on pinned PostgreSQL 16.16.

## Limitations

- Python 3.13.9 locally (pinned 3.13.18 not installed). No independent review.
- The rationale guard is pattern-based; it bounds and screens text but cannot prove a summary is free of reasoning.
- Export sealing needs evidence create rights (tenant admin); evidence reviewers can read and export manifests but not seal.
- Case export content is bounded by the 16 KiB evidence cap.
- The question library is packaged code (v1.0.0), not yet under the ENG-019 documentation review lifecycle.
- Alerts are synthetic records; no detection rule runs.
