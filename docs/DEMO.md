# Local vertical-slice demo (ENG-016)

A one-command, synthetic, two-tenant run of the network vertical slice on a local PostgreSQL. It is a local evaluation aid. It is not a supported deployment, not a production assessment and not evidence of compliance, certification or independent review.

## What it runs

`scripts/demo_vertical_slice.py` wires the real services against a fresh, migrated database. For tenants A and B it:

1. **Onboards** declared fixture sources through the audited inventory service (ENG-011). It marks them eligible and assigns owners where planned.
2. **Collects** through the fixture adapter as durable `fixture_query` jobs (ENG-012/ENG-007). A worker leases each job, rechecks the submitter's authority, re-authorizes the query against the current inventory and grants, and records a row-free summary. Tenant A's second source is bound to a throttled fixture. It fails, gets retried once, and its next retry is refused with `retry_limit_reached`.
3. **Normalizes** the tenant's F01 native sample to OCSF network activity with the harness mapping (ENG-013).
4. **Assesses** health and data quality on seven axes (ENG-014/021) and seals each assessment as `assessment_output` evidence (ENG-008).
5. **Generates findings**, then seals a confidential report as evidence and exports it for the tenant's evidence reviewer (ENG-015).
6. **Probes isolation**: each tenant's reviewer asks to export the other tenant's report, and must be denied.

It prints a summary that is deterministic for the same fixtures, catalog, mapping and reference clock. Generated job, evidence and request IDs and wall-clock times are left out. It writes these files to `--output`:

- `summary.json`: the deterministic summary and its `summary_digest`.
- `exports/tenant-{a,b}-report-export.json` and `.md`: the export manifest and report content for each tenant.
- `run-evidence.json`: execution time, the summary digest, the generated IDs (excluded from replay comparison) and the limitations.

## Run it

Prerequisites: Docker, the pinned uv/Python from the [dependency baseline](DEPENDENCY-BASELINE.md), and a **new** database used for nothing else.

```bash
export UV_PYTHON=3.13.9   # local deviation; the pin is 3.13.18
uv sync --locked --all-groups

# Generated, unique, local-only secrets. Keep them out of the repository.
gen() { python3 -c "import secrets; print(secrets.token_urlsafe(32))"; }
PG=$(gen); MI=$(gen); RT=$(gen); AU=$(gen)
CID=$(docker run -d --name "cdos-demo-$(gen | cut -c1-8)" \
  -e POSTGRES_DB=cdos -e POSTGRES_PASSWORD="$PG" -p 127.0.0.1::5432 \
  postgres:16.16-bookworm@sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37)
PORT=$(docker port "$CID" 5432/tcp | head -1 | sed 's/.*://')
export CDOS_DATABASE_ADMIN_URL="postgresql://postgres:$PG@127.0.0.1:$PORT/cdos"
export CDOS_MIGRATOR_PASSWORD=$MI CDOS_RUNTIME_PASSWORD=$RT CDOS_AUDIT_APPEND_PASSWORD=$AU
export CDOS_MIGRATOR_DATABASE_URL="postgresql+psycopg://cdos_migrator:$MI@127.0.0.1:$PORT/cdos"
export CDOS_RUNTIME_DATABASE_URL="postgresql+psycopg://cdos_runtime:$RT@127.0.0.1:$PORT/cdos"
export CDOS_AUDIT_DATABASE_URL="postgresql+psycopg://cdos_audit_append:$AU@127.0.0.1:$PORT/cdos"

uv run --frozen python scripts/database_preflight.py
uv run --frozen python scripts/provision_database.py
uv run --frozen alembic upgrade head

uv run --frozen python scripts/demo_vertical_slice.py --output build/demo

docker rm -f "$CID"   # remove exactly this container when done
```

The script refuses to run when:

- a database URL is not a single loopback host (`127.0.0.1`, `::1` or `localhost`). This includes a multi-host or socket-path netloc, and any query option other than `sslmode`, `connect_timeout` or `application_name`. So `host`, `hostaddr`, `port`, `service` and `servicefile` overrides are refused;
- any of `PGHOST`, `PGHOSTADDR`, `PGPORT`, `PGSERVICE`, `PGSERVICEFILE` or `PGSYSCONFDIR` is set, because libpq would read it (`PGHOSTADDR` takes effect even when the URL names a host);
- either URL is missing;
- the database already holds sources, jobs, evidence or findings for the demo tenants. It refuses rather than merging into an existing run.

`build/` is git-ignored.

## Expected output (recorded 2026-12-16)

```text
tenant A
  edge-fw-01: job succeeded x1; result partial matched=None returned=11; normalized 5/8 accepted; observed=yes adequate=no
  edge-fw-02: job failed x2, retry retry_limit_reached; result unavailable/throttled matched=None returned=0; normalized 0/0 accepted; observed=unknown adequate=unknown
  findings: coverage_gap(medium), field_required_missing(medium) x2, ownership_unassigned(low), source_observation_unknown(medium), time_quality_defect(medium)
  report: confidential sealed; export 1 report(s), same tenant True
tenant B
  edge-fw-01: job succeeded x1; result complete matched=12 returned=12; normalized 3/5 accepted; observed=yes adequate=no
  findings: field_required_missing(medium) x2
  report: confidential sealed; export 1 report(s), same tenant True
cross-tenant export probes: all four denied
summary digest f993b37b28d6a5ec1e9fba620089441ff0d2592afb8a8d5ae2056b4b782f7c0d
```

What this shows:

- **Partial stays partial.** Tenant A's adapter sample contains a record with no source time, so the job result is partial with an unknown count, never complete.
- **Unavailable is not absence.** The throttled source stays `unknown` on observation and adequacy. It yields `source_observation_unknown`, and the report counts zero `source_not_observed_verified_zero` findings.
- **Quarantine is visible.** Invalid F01 records (for example malformed timestamps) are quarantined and counted, not dropped.

Severity is a triage label by finding kind. A missing finding is not evidence that a threat is absent.

## Known gaps and limits

- **Collection and normalization are not joined.** The fixture adapter's sample and the F01 native records are separate synthetic datasets. The job stores only a bounded, row-free summary (by ENG-012 design), and no contract hands job rows to the normalizer. For a source that has an F01 sample, the health input is a complete sample built from that fixture, labelled `f01-fixture-direct`, and sealed against the collection job. For the throttled source, the health input is the job's actual verified result.
- **The catalog approval is in memory only.** The harness network-traffic profile and mapping are shipped candidates, promoted in memory by `demo:in-memory-promotion`. That is not a reviewed catalog approval. The mapping shows as r3 because promotion creates a new revision.
- **The network guard has a gap.** The script refuses Python-level sockets and name resolution to non-loopback addresses. PostgreSQL connections go through libpq, which the guard cannot see. Those connections are limited by the strict loopback-URL check and the refusal of libpq destination variables, covered by `tests/test_demo_url_guard.py`. Container and host network enforcement is not verified.
- **Identity is development-only.** Principals are development identities with credentials generated in memory per run. There is no OIDC/SAML.
- **The export is a local file.** It is the ENG-008 manifest plus report content written to disk. A governed export mechanism and records handling belong to ENG-024.
- **The demo is not the whole V15 scope.** Build from approved artifacts, restart, backup/restore and teardown tests are not part of this demo; they belong to ENG-025/026.
