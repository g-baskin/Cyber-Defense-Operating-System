# ENG-025 evidence: local operability

**Status:** bounded tested pass for health/errors, metrics, caps, backup/restore and runbook; **V15 and S02b blocked** (see below). Automated local, 2026-12-16. The full suite is verified by CI on the pull request. Independent review is outstanding; this is not acceptance.
**Trace:** V15 (blocked), S02b (blocked), S09a, S09c, S09d, S12; POL-07, POL-08, POL-10; REG-02, REG-09, REG-12. Depends on ENG-007 (jobs), ENG-016 (demo), ENG-024 (holds).

## Implemented

- **Health and errors** (`cdos.api.app`):
  - `/health/live` returns `ok`.
  - `/health/ready` returns `ready` or `not_ready`. It is not ready when identity or audit is missing, audit is degraded, or the optional database probe fails. A probe exception also counts as not ready. No reason is returned.
  - A catch-all handler returns a fixed HTTP 500 body (`internal_error` plus the request ID) with no stack trace, exception type, SQL or message.
- **Bounded database connections** (`cdos.ops.database`):
  - `create_runtime_engine` sends server-side options: connect 5 s, `statement_timeout` 5 s, `lock_timeout` 2 s, `idle_in_transaction_session_timeout` 15 s.
  - The pool is 4 + 2 with a 5 s wait. All limits are bounds-checked.
  - `DatabaseProbe` runs `SELECT 1` under a 1 s local statement timeout and fails closed without detail.
- **Metrics** (`cdos.ops.metrics`, `/metrics`):
  - Prometheus text format: uptime, CPU, peak RSS, threads, request counts and latency histogram by route template, method and status class, and job queue depth (queued/leased/running, summed per tenant under RLS by `cdos.ops.queue`).
  - No IDs, tenants or raw paths appear. Route series are capped at 200; HTTP methods outside GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS become `other`; total request series are capped at 2000 (overflow folds into route and method `other`).
  - Only direct loopback clients are served; proxy headers or non-loopback clients get 404. The endpoint is excluded from OpenAPI.
- **Caps:** these are verified by tests and documented in the runbook: retry cap 2, deadline 30 s, queue 5 and active 1 per tenant, page size 100, plus the database timeouts above. P1 refuses `external_network_enabled`.
- **Compose** (`compose.yaml`):
  - PostgreSQL is pinned to the same digest as CI, health-checked, loopback-only and runs with no-new-privileges.
  - The opt-in `app` service (profile `app`) sits only on an `internal: true` network with no published port. It runs as non-root, read-only, with all capabilities dropped, no-new-privileges, every external flag false, and starts only after a healthy database.
  - No literal secrets appear in the file.
- **Backup/restore** (`cdos.ops.backup`, `scripts/backup_restore.py`):
  - Backup runs `pg_dump --format=custom --create` inside the container and writes a SHA-256 manifest recording size, migration head, row counts and server version. Files are mode 0600.
  - The manifest counts and the dump come from one exported snapshot (a REPEATABLE READ transaction held open while `pg_dump --snapshot` runs). The test commits a write between the counts and the dump; the write is in neither, and verify passes.
  - Restore refuses a checksum mismatch or an existing database, then runs `pg_restore --create --exit-on-error`.
  - Verify checks the migration head (against the manifest and the repository), the row counts, every audit record digest and every evidence seal. P1 has no audit hash chain; each row's digest is checked.
- **Docs:** [runbook](../RUNBOOK.md) (start, stop, teardown, backup, restore, credential rotation, incident steps) and [incident review simulation](../INCIDENT-REVIEW-SIMULATION.md) (synthetic tabletop).

## Executed checks

- `uv run --frozen ruff check .`: pass. `uv run --frozen mypy src`: pass (155 files), after rebasing on `origin/main` with #36 and #39 included.
- Unit: `tests/test_operability.py` (14) and `tests/test_compose.py` (4): **18 passed**.
- Integration on pinned PostgreSQL 16.16 (own container, loopback, generated passwords outside the repository; container removed by exact ID afterwards): `tests/integration/test_operability_db.py` (1) and `tests/integration/test_backup_restore.py` (1): **2 passed**.
  - The backup/restore test seeds data, backs up, confirms restore refuses an existing database and a tampered archive, tears down (drops `cdos`), restores into a fresh database and verifies. It then confirms that roles, grants and forced RLS survive: tenant B sees none of tenant A's evidence, and the runtime role cannot read audit.
  - It runs only with `CDOS_DESTRUCTIVE_RESTORE_TEST=1` and `CDOS_POSTGRES_CONTAINER`, so it is skipped in CI unless configured.
- CLI smoke run: `backup` then `verify` both reported verified; `restore` against the existing database refused (exit 1).
- `docker compose --profile app config -q`: valid.
- The full suite is verified by CI on the pull request, not locally.

## Blocked or not covered

- **V15 blocked:** this package does not build from exact approved artifacts or launch the full containerized demo flow (setup, assessment, report, restart, teardown). The app container was not started.
- **S02b blocked:** runtime egress denial is declared (internal network) and checked only in-process (the default app opens no sockets) and by parsing the compose file. No actual network-boundary probe was run against a started container, and S02b requires one.

## Limitations

- Synthetic local evaluation only. Not a supported deployment and not a disaster-recovery capability.
- There is no measured RTO/RPO, no high availability, no scheduled, encrypted or off-host backup, and no alert routing.
- Roles are cluster-level and are not in the archive, so restore assumes a provisioned cluster.
- Metrics rely on the loopback check only, with no authentication.
- The incident review is a tabletop, not a live exercise.
- The compose parse test uses PyYAML, which is already locked through `uvicorn[standard]` (no new dependency).
- Python 3.13.9 was used locally (the pinned 3.13.18 is not installed). No independent review.
