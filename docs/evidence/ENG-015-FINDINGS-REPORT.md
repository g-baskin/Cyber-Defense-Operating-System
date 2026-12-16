# ENG-015 evidence: findings, deterministic report and redacted export

**Status:** bounded tested pass (automated local), 2026-12-16. Independent review is outstanding; this is not acceptance.
**Trace:** V10, V11, S04, S05, S07, S12; REG-04/05/07/12. Depends on ENG-008 (evidence) and ENG-014 (health).

## Implemented

- `cdos.findings.models`: `Finding` with a closed kind set (`source_not_observed_verified_zero`, `source_observation_unknown`, `field_required_missing`, `time_quality_defect`, `stale_against_cadence`, `coverage_gap`, `ownership_unassigned`, `mapping_candidate_unreviewed`). It carries scope/window, source, owner (assigned/unassigned/unknown), rationale, facts, limitations and provenance (profile, mapping, schema and evaluator versions, assessment digests, evidence IDs). The finding ID is a uuid5 over the content, excluding generated evidence IDs. Generated text is checked against forbidden wording (secure, compliant, no threats and similar).
- Severity rule `eng015-severity-1` (by kind only, no model): high = verified zero, stale; medium = unknown observation, required field, time quality, coverage gap; low = unassigned owner, unreviewed mapping. Severity is a triage label, not a risk or threat rating.
- `cdos.findings.generator.generate_findings`: input is sealed, integrity-verified, unredacted `assessment_output` evidence for one tenant and the exact scope window, plus the inventory population and catalog mapping statuses. The output is deterministic and sorted. Coverage uses ENG-014 `compute_coverage`; an unknown population gives a gap with no denominator.
- `cdos.findings.service.FindingService`: `record`, `generate_and_record`, `list_findings`, `change_status`, `generate_report` and `export_report`, all through `AuditService`.
  - Status changes are append-only events and need a human role (no runtime worker).
  - Allowed transitions are open to accepted_risk, resolved or not_applicable, and reopen. Each status needs a matching reason code.
  - `resolved` needs a same-tenant evidence ID.
  - Changes use optimistic sequence numbers.
- Report (`cdos.findings.report`): the canonical JSON lists sources, per-axis state/reason, coverage, findings, owners, statuses, limitations, versions and assessment digests. Generated evidence IDs sit outside the canonical body. The canonical digest is taken over the body after redaction.
  - Redaction uses ENG-008 `redact`; owner labels and status actors are masked and notes are dropped below confidential.
  - The report is sealed as evidence kind `report` at the requested classification (internal or confidential, capped at clearance). Markdown rendering is included.
  - Export is the ENG-008 export manifest plus report content, for the requester's tenant only.
- Review fixes:
  - `list_findings` applies ENG-008 redaction (rule set `eng015-finding-read-1`) below confidential clearance, so status-event actor, membership and note are removed from every historical event for analysts.
  - Coverage findings record `assessment_set` and `population_scope`, and reports select only findings matching their exact assessment set and source scope.
  - The report builder rejects assessments whose source is outside the scope or duplicated.
- Migration `20261216_0010_findings` (revises `20261216_0009`): `finding` and `finding_status_event` tables with forced RLS, runtime SELECT/INSERT only, append-only triggers, and checks on kinds, statuses, transitions, scope-level coverage gaps and evidence for resolved. Policy: the `finding` resource type is granted to admin (create/update/list), analyst and evidence reviewer (read/list).

## Executed checks

- `uv run --frozen ruff check .`: pass. `uv run --frozen mypy src`: pass (109 files).
- `uv run --frozen pytest -q` with PostgreSQL integration enabled, after rebasing onto #28: **1145 passed, 0 skipped** (one StarletteDeprecationWarning from the #28 API tests). New: `tests/test_findings.py` (20), `tests/integration/test_findings_db.py` (4).
- Migration: preflight, provision, upgrade to head, downgrade to 0009 and upgrade again on pinned PostgreSQL 16.16.

## Limitations

- Python 3.13.9 locally (pinned 3.13.18 not installed). No independent review.
- Report content is bounded by the 16 KiB evidence cap; large scopes are rejected, not paged.
- Accepted risk has no expiry yet. Status notes are bounded free text with a character allowlist.
- Owner labels are supplied by the caller from the inventory; inventory reads are audited by ENG-011, not here.
- No compliance, control or detection-efficacy conclusion is made. The absence of a finding is not evidence of absence.
