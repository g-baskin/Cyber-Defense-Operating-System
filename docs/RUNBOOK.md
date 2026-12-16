# CDOS local operations runbook (ENG-025)

Scope: one developer machine running the **synthetic evaluation** build. This is not a production runbook and covers no real customer data. Bind everything to loopback, keep generated credentials outside the repository, and never point these commands at an existing operational database.

## 1. Start

1. Generate distinct credentials for this shell only (at least 24 characters each):
   ```bash
   gen() { uv run --frozen python -c "import secrets; print(secrets.token_urlsafe(32))"; }
   export CDOS_POSTGRES_BOOTSTRAP_PASSWORD=$(gen) CDOS_MIGRATOR_PASSWORD=$(gen) \
          CDOS_RUNTIME_PASSWORD=$(gen) CDOS_AUDIT_APPEND_PASSWORD=$(gen)
   ```
2. Start PostgreSQL (pinned digest, loopback port 5432, health-checked): `docker compose up -d postgres`. Wait until `docker compose ps` shows it as healthy.
3. Export the URLs (loopback only), then preflight, provision and migrate:
   ```bash
   export CDOS_DATABASE_ADMIN_URL="postgresql://cdos_bootstrap:$CDOS_POSTGRES_BOOTSTRAP_PASSWORD@127.0.0.1:5432/cdos"
   export CDOS_MIGRATOR_DATABASE_URL="postgresql+psycopg://cdos_migrator:$CDOS_MIGRATOR_PASSWORD@127.0.0.1:5432/cdos"
   export CDOS_RUNTIME_DATABASE_URL="postgresql+psycopg://cdos_runtime:$CDOS_RUNTIME_PASSWORD@127.0.0.1:5432/cdos"
   export CDOS_AUDIT_DATABASE_URL="postgresql+psycopg://cdos_audit_append:$CDOS_AUDIT_APPEND_PASSWORD@127.0.0.1:5432/cdos"
   uv run --frozen python scripts/database_preflight.py
   uv run --frozen python scripts/provision_database.py
   uv run --frozen alembic upgrade head
   ```
4. Optional synthetic data: `uv run --frozen python scripts/demo_vertical_slice.py --output build/demo` (see [DEMO.md](DEMO.md)).
5. API on the host, bound to 127.0.0.1:8080: `uv run --frozen python -m cdos`.
   - Optional no-egress container:
     - build it with `docker build -t cdos-local:evaluation .`;
     - set `CDOS_APP_RUNTIME_DATABASE_URL` and `CDOS_APP_AUDIT_DATABASE_URL` to the runtime and audit roles at host `postgres:5432`;
     - run `docker compose --profile app up -d --no-build app`.

     It sits only on the `internal: true` network and publishes no port. Its HEALTHCHECK turns healthy only when readiness is `ready`. Without the two URLs it stays `not_ready`.

When several people share one machine, start a container with a unique name and a random loopback port (`-p 127.0.0.1::5432`, then `docker port`) instead of compose, and remove it by exact ID.

## 1a. Containerized launch check (V15/S02b)

`uv run --frozen python scripts/launch_check.py --output build/launch-check` runs the whole local launch under a unique compose project, with generated credentials held only in memory. It:
- builds the image from the pinned bases and lockfiles;
- starts PostgreSQL on a random loopback port, then provisions and migrates from the host (section 1);
- starts the app and waits for readiness;
- runs `scripts/egress_probe.py` inside the app container (public TCP and DNS must fail, internal PostgreSQL must work);
- runs the ENG-016 demo inside a container of the image, with the repository mounted read-only and `scripts/container_db_forward.py` relaying loopback 5432 to the internal `postgres` service;
- stops and starts everything, and checks that the data and readiness survive;
- backs up, drops, restores and verifies the database;
- tears down with `down -v`, removes the built image by exact ID, and checks that no container, volume or network with the project label remains.

It writes `launch-check.json` (no credentials or URLs) and exits 0 only if every step passed. On failure it removes its own project and image. When Docker's default address pools are exhausted, it picks two free `/28` subnets in 10.254.0.0/16 through a generated override file. It needs Docker and network access for the build stage, and is not wired into CI.

## 2. Health, errors and metrics

| Endpoint | Meaning | Exposure |
|---|---|---|
| `GET /health/live` | The process answers: `{"status":"ok"}` | Public within loopback |
| `GET /health/ready` | `ready` (200) or `not_ready` (503). Not ready when identity or audit is missing, audit is degraded, or the configured database probe (`SELECT 1` under a 1 s statement timeout) fails. No reason is returned. | Public within loopback |
| `GET /metrics` | Prometheus text: uptime, CPU, peak RSS, threads, request counts and latency by route template and status class, and job queue depth (queued/leased/running) when configured | Direct loopback clients only; a non-loopback client or any `Forwarded`/`X-Forwarded-For`/`X-Real-IP` header gets 404. Not in OpenAPI. |

The default `python -m cdos` app has no identity or audit attached, so readiness reports `not_ready` by design. Unhandled errors return HTTP 500 with `{"error":{"code":"internal_error","message":...,"request_id":...}}` and no stack trace, exception type or SQL. Use the request ID to correlate with local logs.

## 3. Limits (verified by tests)

| Limit | Value | Where |
|---|---|---|
| Job attempts (retry cap) | 2 | `cdos.jobs.models.P1_MAX_ATTEMPTS` |
| Job deadline / lease | 30 s / 10 s | `P1_MAX_JOB_SECONDS`, `P1_MAX_LEASE_SECONDS` |
| Queued / active jobs per tenant | 5 / 1 | `P1_MAX_QUEUED_PER_TENANT`, `P1_MAX_ACTIVE_PER_TENANT` |
| API page size | 1 to 100 (default 50) | `cdos.api.routes.common.MAX_PAGE_SIZE` |
| DB connect / statement / lock / idle-in-transaction | 5 s / 5 s / 2 s / 15 s | `cdos.ops.database.P1_LIMITS` (sent as connection options) |
| DB pool | 4 + 2 overflow, 5 s wait | `P1_LIMITS` |
| Metric route series | 200 (then `other`) | `cdos.ops.metrics.MAX_ROUTE_SERIES` |

## 4. Stop and teardown

- Stop: stop the host process (Ctrl-C), then run `docker compose --profile app down`.
- Full teardown of local synthetic data: `docker compose down -v` (this removes the `cdos-postgres` volume). For a standalone container, use `docker rm -f <exact container ID>`.
- Delete generated env files and `build/` output. Never use name patterns to remove containers on a shared machine.

## 5. Backup

```bash
export CDOS_POSTGRES_CONTAINER=<exact docker container ID>
export CDOS_POSTGRES_SUPERUSER=cdos_bootstrap   # compose; standalone containers use postgres
uv run --frozen python scripts/backup_restore.py backup --out <dir outside the repo>
```

The backup writes `cdos-<UTC>.dump` (`pg_dump --format=custom --create`, made inside the container) and `cdos-<UTC>.manifest.json`. The manifest records the SHA-256, size, migration head, audit and evidence row counts and the server version. Both files are mode 0600. A backup is not encrypted: keep it on the local machine and delete it after use.

## 6. Restore and verify

1. Stop the app, and drop the database only if you mean to replace it: `docker exec <ID> dropdb -U <superuser> --force cdos`.
2. Restore with `uv run --frozen python scripts/backup_restore.py restore --manifest <manifest>`. The restore refuses if the checksum does not match or the `cdos` database still exists.
3. Verify with `uv run --frozen python scripts/backup_restore.py verify --manifest <manifest>`. This checks:
   - the migration head equals both the manifest and the repository head;
   - the row counts match;
   - every audit record digest recomputes;
   - every evidence seal (content and record digest) verifies.

   Any mismatch exits non-zero.
4. Restart and check `/health/ready`. Roles are cluster-level and are not in the archive: restore into the same provisioned cluster, or run `provision_database.py` first.

## 7. Rotate development credentials

1. Generate new values for `CDOS_MIGRATOR_PASSWORD`, `CDOS_RUNTIME_PASSWORD` and `CDOS_AUDIT_APPEND_PASSWORD`, all distinct.
2. Rerun `uv run --frozen python scripts/provision_database.py`. It runs `ALTER ROLE ... PASSWORD` for each login role.
3. Re-export the three URLs and restart the app and workers. Old sessions fail on reconnect.
4. To rotate the bootstrap password, connect as bootstrap and run `ALTER ROLE cdos_bootstrap PASSWORD '<new>'`, then update `CDOS_DATABASE_ADMIN_URL`. The compose `POSTGRES_PASSWORD` applies only when the volume is first initialized.
5. Development identity credentials are generated per run by the synthetic harness and are never stored, with one opt-in exception for local browser review. `scripts/v14_browser_harness.py --database --token-file ~/.config/cdos/dev-token` gives the tenant A analyst (`a.analyst`) one credential that lasts across restarts.
   - It is generated on first use (per installation, POL-01) and stored only in that file. The file must be mode 0600, owned by you and outside the repository. The credential is never printed.
   - Every other synthetic principal still gets a fresh credential each run.
   - To rotate it, delete the file and restart the harness.

## 8. Incident steps (local evaluation)

1. **Detect:** look for readiness `not_ready`, `5xx` growth or queue depth on `/metrics`, the `protected_audit_unavailable` or `database_probe_failed` log events, or failed demo checks.
2. **Contain:** stop the app or worker. Revoke the affected development session or membership. Rotate the affected role password (section 7). Keep runtime egress disabled; P1 refuses `CDOS_EXTERNAL_NETWORK_ENABLED=true`.
3. **Preserve:**
   - take a backup with its manifest (section 5) before changing data;
   - place an ENG-024 legal hold on the affected synthetic evidence;
   - do not delete audit rows (the runtime role cannot).
4. **Investigate:** as the admin role, query `audit_event` for the actor, tenant and time window (decision/outcome pairs, denials, `failed` outcomes). Review findings and the case timeline (ENG-015 and ENG-036).
5. **Recover:**
   - restore into a fresh database (section 6) only if the data is suspect;
   - verify, then confirm readiness;
   - re-run the affected demo or job; never force a job to succeed.
6. **Review:** record the timeline, the decisions, the evidence IDs and the residual risk, using [INCIDENT-REVIEW-SIMULATION.md](INCIDENT-REVIEW-SIMULATION.md) as the template.

## Limitations

- Local synthetic evaluation only.
- No measured RTO/RPO, no high availability, no scheduled or off-host backups, and no backup encryption.
- Metrics have no authentication beyond the loopback check; do not expose the port.
- Container egress denial relies on Docker's `internal` network; it is probed at runtime by the launch check, on Docker Desktop only.
- Not a supported deployment.
