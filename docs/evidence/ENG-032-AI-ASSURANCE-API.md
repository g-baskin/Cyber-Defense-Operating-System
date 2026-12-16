# ENG-032: AI assurance API (backend) and V19 control decision persistence

**Executed 2026-12-16 UTC | Branch `feature/eng-032-ai-assurance-api` | Result: tested pass for the bounded synthetic subset below. Not independently reviewed or accepted. The React screen is a later package.**

Traceability: ENG-032 backend portion; AI-001, AI-002, AI-005, AI-006; V17, V18 (view), V19; A01, A07, A08; S01, S04, S12. Builds on ENG-029, ENG-030/031, ENG-033/034 and ENG-023a. Synthetic and model-disabled: no model, provider, tool execution or live data.

## What was built

- **V19, persisted control decisions.** Migration `20261216_0013_ai_control_decisions` adds `ai_control_decision` with these protections:
  - forced row-level security for tenant isolation;
  - append-only: a trigger refuses UPDATE and DELETE;
  - the same trigger refuses any row whose `previous_digest` is not the stored digest of the previous row in the run (genesis for row 1), so the ENG-030 tamper-evident chain is enforced in storage too;
  - a check constraint allows only `denied` / `allowed_contract_only` with `execution_disabled` and `executed = false`.

  `cdos.ai_controls.persistence.AIControlDecisionService` behaves as follows:
  - `record_chain` writes through `AuditService.execute_mutation`: the policy decision is audited first, the rows are inserted in a tenant transaction, and the success outcome is appended before commit, so an outcome-audit failure rolls the rows back.
  - A chain that fails verification or names another tenant is an audited denial (`control_chain_invalid`).
  - `read_chain` re-verifies every digest. Another tenant's run reads as not found.
  - Only the tenant admin role holds the new `ai_control_decision` resource type.
- **Read-only API (GET only), new resource type `ai_assurance`** for tenant admin, analyst and evidence reviewer. Runtime worker, catalog reviewer and action approver are denied, and every read and denial is audited.
  - `/api/v1/ai/frameworks`: the pinned ENG-029 register. Each source shows edition, document ID, final/draft/community status, handling and whether it is mappable (draft and link-only are not).
  - `/api/v1/ai/inventory` and `/api/v1/ai/inventory/assets/{asset_id}`: the tenant inventory view: assets, unknowns, agents with their own tool scopes, gated tools, models, memory stores, and unresolved/unknown lists. Another tenant's asset returns the same 404 as a missing one.
  - `/api/v1/ai/coverage`: ENG-031 coverage per identity/model/tool/memory/approval. An unknown denominator stays `null` with no percentage.
  - `/api/v1/ai/framework-evidence`: per-requirement evidence state for the tenant's linked use case, with mapping version, revision, review status and digest. Every requirement and the response carry `conformance: "not_assessed"` and a no-conformance statement.
- Snapshots come from `cdos.ai_assurance.workspace.build_snapshot`, a server-configured store (`StaticAIAssuranceStore`). P1 ships no tenant AI data; with no store configured the API answers `service_unavailable`.
- **Risk register.** `docs/THREAT-MODEL.md` now has AI P1 rows for AI-T01, T03, T04, T05, T06 and T08, each with status, owner role and evidence. Nothing is waived; all rows stay open beyond the synthetic boundary.
- **OpenAPI.** `docs/api/openapi-v1.json` was regenerated and the workspace route count moved from 20 to 25 (15 ENG-023a paths, 1 ENG-039 export, 4 ENG-023d health and findings paths, 5 ENG-032 AI paths).

## Verification

- After the final rebase onto main with ENG-024 (#36) and ENG-023d (#39): `uv run --frozen ruff check .` and `uv run --frozen mypy src` pass (153 files); `test_ai_assurance_api`, `test_workspace_api`, `test_policy`, `test_audit` and `test_repository_artifacts`: **86 passed, 0 skipped.** The counts below are from the earlier run on the ENG-036 base.
- **Local tests covered only the new and affected test files. Hosted CI runs the full suite on the PR and is authoritative.**
  - Unit: `tests/test_ai_assurance_api.py` (26 cases), `tests/test_workspace_api.py`, `tests/test_ai_fixture.py`, `tests/test_policy.py`, `tests/test_audit.py`, `tests/test_repository_artifacts.py`, `tests/test_compliance_oscal.py`, `tests/test_cases.py`: **141 passed, 0 skipped.**
  - Integration on PostgreSQL 16.16 (pinned digest, own container on a random loopback port, since removed): `tests/integration/test_ai_control_decisions_db.py` (4 cases), `test_workspace_api_db.py`, `test_protected_audit.py`: **19 passed, 0 skipped.**
  - The integration run used the earlier chain 0011→0013 (applied, downgraded to 0011, upgraded again, single head). After ENG-024 (#36) merged, 0013 was re-chained onto 0012; that chain and the integration suite were not rerun locally and are covered by hosted CI.
- Codex review on #38, both fixed:
  - P1: a snapshot is refused at construction (including `dataclasses.replace`) unless every nested `tenant_id` in inventory, view, coverage, linkage and framework report matches `snapshot.tenant_id`. Tested by swapping each part and a nested report tenant.
  - P2: minimization references are deduplicated in first-seen order, so retransmitted rejected records no longer raise `DUPLICATE_EVIDENCE`. Tested by feeding the rejected results twice; the report is unchanged.
- Manifests: `evidence/manifests/V19-eng032-pass.json` (V19 moves from blocked to pass), `V17-eng032-pass.json`, `A08-eng032-pass.json`, `A01-eng032-pass.json`.

## Limitations

- **Migration numbering.** The migration is numbered 0013 and chained to main's head `20261216_0012` (ENG-024). Any migration merged ahead of this PR would need another re-chain.
- Local run on Python 3.13.9 (pin 3.13.18). No independent review. The register and the AI framework mapping remain candidates. `evidence_present` means a typed evidence reference exists, not that a control operates or a framework is met.
- AI views are rendered from in-memory snapshots, not from the ENG-029 database inventory service. Snapshots are not yet persisted or versioned per request.
- No React screen yet; that follows the data views PR.
