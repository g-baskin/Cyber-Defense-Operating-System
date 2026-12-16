# ENG-037: tenant context memory (contracts only)

**Status:** bounded tested pass, local run. Not independently reviewed or accepted. Trace: AI-005, AI-013 (contract portion); A04, A05, S01, S04. Maintainer-authorized synthetic extension (2026-12-15). No model reads memory and nothing executes.

## Implemented

- `src/cdos/memory/models.py`:
  - `FactVersion` is an immutable, SHA-256-sealed version of a fact. Edits create new versions.
  - There are six closed kinds: `approved_service`, `known_benign_pattern`, `asset_criticality`, `business_owner`, `maintenance_window` and `expected_behavior`. Each kind has a typed value with restricted character sets. There is no instructions field, and `description` is inert text of 500 characters or fewer.
  - Scope is a set of `source:`, `asset:` or `identity:` references (1 to 20).
  - Provenance is `human_author` (the proposer) or `derived_from_verdict` (a case reference plus 1 to 10 evidence references). Agent proposals must be `derived_from_verdict`.
  - `expires_at` is optional, after creation, and no more than 400 days out.
  - `version_status` is pure. It returns pending, active, expiring (within 14 days), expired, revoked (fact-level and terminal), superseded or rejected. Only an approval bound to the exact digest by someone other than the proposer counts.
  - `select_retrievable` / `ContextQuery` look up one kind by scope and return at most 50 facts in a fixed order. The result is limited to the caller's tenant and to approved, active or expiring, current versions.
  - `RetrievedContext` is fixed as `trust="untrusted_context"`, `content_role="data"` and `grants_permission=False`. Each fact carries its version, provenance, approver and digest.
- `src/cdos/memory/service.py`: `ContextMemoryService.propose / review / retrieve`.
  - Identity is revalidated on every call.
  - Proposing needs the analyst, context_steward, fixture_tenant_admin or runtime_worker role. A principal acting as an agent may only propose, and the agent must be approved and in tenant scope.
  - Review needs the new `context_steward` role and must come from a human. The proposer cannot review, and the owner or author of a proposing agent cannot approve.
  - Expired, superseded and revoked facts cannot be approved. Changing a fact's kind is denied.
  - Every write, read and denial is audited through `cdos_append_memory_audit` in the same transaction. The audit envelope holds identifiers and a fixed reason, never fact content. If audit fails, the operation fails closed, and denials stay denied.
- New operations `memory_propose`, `memory_review` and `memory_revoke`; they are granted by no role. New role `context_steward`. New audit resource type `context_fact`.

## Migration

`20261216_0009_context_memory` adds `context_fact_version` and `context_fact_review`:

- Forced RLS. Runtime gets SELECT and INSERT only, and a trigger rejects UPDATE and DELETE.
- Check constraints cover kind, value and provenance consistency, bounds and digests.
- A review guard trigger rejects self-review and digest mismatches.
- A definer audit function is limited to context-fact and redacted records for the transaction's own tenant.

It chains to `20261216_0007` and **must be rebased onto 0008 at merge** if that lands first. Upgrade, downgrade to 0007 and re-upgrade were executed on a fresh pinned container.

## Executed checks (local, 2026-12-16 UTC)

- `uv run --frozen ruff check .`: pass.
- `uv run --frozen mypy src`: pass (84 files).
- `uv run --frozen pytest -q`: 863 passed, 0 skipped, integration included. This covers 17 unit tests in `tests/test_context_memory.py` and 7 tests in `tests/integration/test_context_memory_persistence.py`.

## Limitations

- Contract only. No model consumes retrieved context. The inertness test shows that `check_tool_use` and `verify_approval` outcomes are unchanged and that neither function takes memory input. It does not test model behaviour.
- Reviewer roles come from the development identity provider. Enterprise IdP and UI review are out of scope.
- Retrieval reads at most 500 candidate facts per query. Facts can be revoked but not purged, and retention/hold is not implemented.
- The local interpreter and uv deviate from the pins; hosted CI is authoritative. No independent review has been performed.
