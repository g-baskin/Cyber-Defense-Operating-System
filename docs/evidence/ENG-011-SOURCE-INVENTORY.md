# ENG-011 catalog-first source inventory: evidence

**Gate:** G2, synthetic only, under the maintainer's 2026-12-15 G1-G3 synthetic authorization. **Trace:** V02 (TEL-002), V11 owner portion (TEL-011), S01, F07. **Status:** tested-pass locally. Not accepted; independent review is outstanding.

## Implemented

- `src/cdos/inventory/` contains `SourceInventoryService` with `register_owner`, `register`, `discover`, `get`, `list` (cursor pagination, max 100), `owner_history`, `assign_owner`, `unassign_owner`, `resolve` (an `evidence:` reference is required), `set_eligibility` and `query_inventory`. The tenant always comes from the server-derived principal.
- Catalog-first: registration requires an exact profile revision that `Catalog.require_approved` accepts. Candidate, rejected, superseded, retired (withdrawn) and unknown revisions are refused. A server-configured `ProfileBinding` must bind the connector to that profile. The connector must exist in the ENG-006 `CapabilityRegistry` with the declared format, and the environment must be in the tenant's `InventoryScope`.
- Each source has a stable UUID, display name, connector and capability version, profile and revision, environment and format. It also carries an eligibility state (eligible, ineligible or unknown), a closed-vocabulary reason, an owner status (assigned or unassigned) with append-only history, and a resolution status (resolved, ambiguous, duplicate_candidate or unknown).
- A shared display name (case and whitespace folded) leaves every source ambiguous until each one is resolved with evidence. Matching connector, profile and environment marks the source as a duplicate_candidate. Peers that had been resolved without evidence are demoted to ambiguous/unknown. An advisory transaction lock prevents a race between concurrent same-name registrations.
- Discovery is offline and bounded. It reads only the enumerated `synthetic-network-v1` fixture, with no path, network or caller-supplied candidates, and it is idempotent by discovery key.
- `query_inventory` returns a `QueryInventoryResult` holding an ENG-006 `SourceInventory`, an `exported` count and a `truncated` flag.
  - Only resolved, eligible sources go in, and each must be in the tenant's *current* scope and on a profile revision that is still approved.
  - The filters run in SQL before the limit (default 1,000), and the whole filtered set is read in keyset-paged batches.
  - If more sources qualify than the limit allows, `truncated` is true. Callers must treat the lookup as partial, not as proof that a source is absent.
- The discovery report is rebuilt from the stored records, so sources demoted by a later same-name candidate show as ambiguous.
- Migration `20261216_0004` adds `source_owner`, `source_instance` and `source_owner_history`. It has composite tenant foreign keys and CHECK invariants, and enables and forces RLS with the tenant policy. Runtime grants: SELECT/INSERT on owners and history (append-only) and SELECT/INSERT/UPDATE on instances. No table grants DELETE or TRUNCATE. `down_revision` is temporarily `20261215_0002` and must be rebased onto `20261216_0003` at merge.

## Policy decision (deliberate P1 choice)

Inventory mutations are limited to `fixture_tenant_admin`. Analysts may read sources (get and list). Owner-assignment history uses a separate `source_owner_history` resource type that only the tenant admin role holds. Every decision, success and failure goes through the policy engine and protected audit.

## Audited mutations

`AuditService.execute_mutation` commits the decision record before any change. It appends the success outcome while the mutation transaction is still open, so an audit failure rolls the mutation back (this is tested). **Residual:** if the database commit fails *after* the success outcome was appended, the append-only record cannot be amended. The service is only marked degraded. A transactional outbox or two-phase design is future work.

## Executed checks (local, commit 4c1aeb30de6a7268303989910cd8e8ad13097b66)

- `uv run pytest`: 296 passed, 0 skipped. This includes 12 PostgreSQL inventory integration tests and 6 unit tests.
- `uv run ruff check .` and `uv run mypy src`: pass.
- `alembic upgrade head`, then a downgrade to 0002 and upgrade again: pass.

Manifests: `evidence/manifests/V02-eng011-pass.json`, `V11-eng011-pass.json`, `S01b-eng011-pass.json`.

## Limitations

Synthetic data only, and no live discovery. Owners are tenant-scoped labels, not identity-directory principals. There is no merge or confirm-duplicate workflow. No REST endpoints were added. The run used Python 3.13.9 rather than the pinned 3.13.18. Independent review is outstanding.
