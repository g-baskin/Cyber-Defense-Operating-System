# ENG-009 synthetic tenant and identity harness

**Executed 2026-12-16T03:00:45Z | Base commit `76d55d2 (origin/main at run time)` plus the ENG-009 change set in this PR | Result: bounded tested pass in a local workspace. Hosted CI is the authoritative pinned run.**

Traceability: ENG-009; V15 (harness subset), S01b (fixture/role subset), S01c (harness seeding
subset), S02a (fixture path subset), S03a/b (fixture subset), S12a (fixture subset). Synthetic
data only. Maintainer authorization covers implementation; independent review has not happened,
and this is not G1 completion or acceptance.

## Implemented boundary

- `tests/harness/` (test-only, not in the wheel): fixed UTC reference clock, two invented
  tenants (UUIDs reuse the ENG-003/004/005 test tenants), a development identity harness built on
  `cdos.identity.development`, a fixture manifest contract and loader, an independent F01
  reference oracle and a fixture scanner. There are no migrations, new dependencies or `src/` changes.
- Principals: tenant A has admin, analyst and evidence reviewer roles; tenant B has admin,
  analyst and runtime worker roles. Each tenant also has revoked-membership, revoked-session,
  expired and unverified (no provisioned session) variants. IDs and session windows are
  deterministic. Credentials are generated per run, kept in memory and excluded from snapshots.
- Fixtures: F01 network-traffic records for tenant A (8) and tenant B (5), hand-authored expected
  outputs, and record manifests pinned by SHA-256. Access cases are evaluated through the
  existing `policy.engine.authorize`, not a harness-specific rule.
- Pytest fixtures: `reference_clock`, `synthetic_harness`, `identity_harness`,
  `fixture_catalog`, `tenant_a`, `tenant_b`; integration: `harness_runtime_engine`,
  `seeded_harness_database`.

## Executed checks

Local macOS workspace, PostgreSQL 16.16 container (pinned digest
`sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37`) on 127.0.0.1:5542 with
generated per-run passwords kept out of the repository.
**Deviation:** Python 3.13.9 (`UV_PYTHON=3.13.9`) was used because 3.13.18 is not installed
locally. Hosted CI on 3.13.18 is the authoritative pinned run.

| Command | Result |
| --- | --- |
| `uv sync --locked --all-groups` | pass |
| `uv run python scripts/database_preflight.py` | pass (server 16.16, loopback only) |
| `uv run python scripts/provision_database.py`, `uv run alembic upgrade head` | pass (20261215_0001, 0002) |
| `uv run ruff check .` | pass |
| `uv run mypy src` | pass (21 source files) |
| `uv run pytest` | **117 passed**, 0 skipped (62 existing + 55 new; 18 PostgreSQL integration tests including 2 new) |

New tests: 53 in `tests/test_synthetic_harness.py` (determinism and no wall clock; per-tenant
roles; active resolution and revalidation; 8 revoked/expired/unverified variant denials; fixed-clock
expiry and runtime revocation; forged credential; oracle equals hand-authored expected output for
both tenants; replay stability; tenant-scoped record access; scanner over all fixture files plus
11 planted-sample detections; 18 loader negatives) and 2 in
`tests/integration/test_harness_tenant_isolation.py` (principal-derived tenant context lists
only own resources and cannot read, update or delete the other tenant's resources; no-context
read returns zero; cross-tenant insert and cross-tenant link denied).

## Limitations

- The F01 oracle validates a harness record contract. It is not the product evaluator, an OCSF
  mapping (ENG-013) or telemetry health (ENG-014). The design manifest
  `network-traffic-v1.json` stays design-only.
- Only F01 exists; F02–F13 and query states from real connector contracts (ENG-006/012) are not covered.
- The scanner is pattern-based and limited to `fixtures/`; it is not a general secret scanner.
  Exact harness principal keys and file names ending in .json, .md or .py are exempt from the
  host-name check.
- Development identity only; no enterprise IdP. The local run used Python 3.13.9; independent
  review is outstanding.
