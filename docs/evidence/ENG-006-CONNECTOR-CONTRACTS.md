# ENG-006 connector and query contract verification

**Executed 2026-12-16 UTC | Commit `154676bdf28478f0c3f3c7c4dac102e273f5dc65` | Result: tested pass for the bounded contract scope.**

Traceability: ENG-006; V02, V04, S02, S06, S09 (bounded subsets); REG-01/02/06/09; POL-02/05/07;
TM-01/02/05/11/12. Maintainer (g-baskin) authorized G1-G3 synthetic-only implementation on
2026-12-15 and is the acting owner. Independent security review has not been performed. This is
not G1 completion or acceptance.

## Implemented boundary (`src/cdos/connectors/`)

- `limits.py`: proposed P1 ceilings from validation plan section 5 (31-day interval, 50 fields,
  20 predicates, depth 4, 1,000 rows, 2 MiB, 10 s). Capabilities and grants may only be tighter.
- `capabilities.py`: immutable, `read_only` capability definitions (metadata/sample/aggregate,
  formats, field/filter/group allowlists, profile and schema version refs); a closed registry with
  no dynamic loading; a tenant-keyed source inventory that rejects unsupported registrations.
- `query.py`: untrusted `QuerySpec` with no tenant, principal, query string, path, URL or command;
  explicit UTC half-open interval; bounded filter AST (eq/ne/in/gt/gte/lt/lte/exists, and/or/not)
  checked iteratively before parsing; stable error codes that never echo input.
- `authorization.py`: base policy engine authorization (identity revalidation, tenant, purpose,
  role/resource/operation) then source, capability, field, limit and window checks, then a single
  paired role grant covering source, operation, every referenced field, interval and budget.
  The role holding that grant must itself permit the `source` resource type and the mapped
  operation in the base role grants, so no role borrows another role's permission (review fix).
  Grants are never merged across roles. Default deny; no model participates.
- `results.py`: complete/partial/denied/unavailable/invalid/cancelled/failed states with counts,
  partial reasons, paging, warnings, query reference, UTC retrieval time and separate source
  event/index times. Only a complete known-zero result supports "no matches in this scope".
  Cancelled and other non-data states discard rows. `verify_result` binds a result to its
  authorized query. `ReadOnlyConnector` is an interface only.

## Executed checks

Local, against a throwaway PostgreSQL 16.16 container (pinned digest, loopback port 5541,
generated passwords kept outside the repository): `database_preflight.py` pass, role provisioning
and `alembic upgrade head` succeeded.

| Command | Result |
| --- | --- |
| `uv run pytest` | 143 passed, 0 failed, 0 skipped |
| `uv run pytest -m "not integration"` | 127 passed (81 new ENG-006 tests) |
| `uv run pytest -m integration` | 16 passed, 0 skipped |
| `uv run ruff check .` | pass |
| `uv run mypy src` | pass (27 files) |

**Toolchain deviation:** run with `UV_PYTHON=3.13.9` and uv 0.9.13 because the pinned Python
3.13.18 and uv 0.13.15 are not installed on this machine. Hosted CI (pinned 3.13.18 / uv 0.13.15)
is the authoritative run. `uv build`, `pip-audit` and SBOM generation were not run locally and
are left to CI. `ruff format --check .` flags three pre-existing files on `main`; not changed here.

### Review fix round (PR #3, cross-role borrowing)

The base policy unions resource types and operations across a principal's roles, so a query grant
held by one role could pass with another role's permission (for example a runtime worker grant
for `aggregate` plus a catalog reviewer supplying COUNT). The fix requires the grant's own role to
permit both. Four negative borrowing cases and one positive multi-role test were added; the
negative cases fail when the check is disabled. Same local toolchain; DB code untouched.

| Command | Result |
| --- | --- |
| `uv run pytest` (no DB environment) | 132 passed, 0 failed, 16 skipped (PostgreSQL integration not configured) |
| `uv run pytest -m "not integration"` | 132 passed (86 ENG-006 tests) |
| `uv run ruff check .` / `uv run mypy src` | pass / pass (27 files) |

The 16 integration tests were not re-run in this round; their last local pass is recorded above
for commit `154676b`. The manifests record that earlier execution.

Manifests: `evidence/manifests/S02a-eng006-blocked.json`, `S06a-eng006-pass.json`,
`S09a-eng006-blocked.json`, `V04-eng006-blocked.json`, `V02-eng006-not-run.json`.

## Limitations

- Contracts only: no adapter, fixture execution (ENG-012), durable job (ENG-007), inventory or
  discovery (ENG-011), HTTP endpoint, migration, data access or network. Execution-time row, byte
  and deadline enforcement and the worker/connector recheck (S06d) are deferred.
- Connector-specific denial reasons are returned in the decision but are not yet written to the
  protected audit trail; the base source read still passes through the ENG-005 audited read guard
  (tested). Audit coupling for query execution belongs to ENG-007.
- Grant sets are server-supplied in-memory configuration; persistence and review workflow are open.
- The `in` value cap (50), string value cap (256) and group-by cap (5) are ENG-006 contract choices,
  not values from the validation plan.
