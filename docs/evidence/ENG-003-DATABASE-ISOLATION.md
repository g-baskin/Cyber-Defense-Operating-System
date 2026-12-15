# ENG-003 database isolation verification

**Executed 2026-12-15 | Commit `034ab5548e00805124448d9e8fb0be7752b53855` | Result: tested pass for the stated synthetic CI boundary.**

This record covers the first PostgreSQL tenant-persistence boundary. It does not complete G1 or
establish production, SaaS, regulatory or local-Compose readiness.

## Executed environment

- GitHub Actions run 6, Ubuntu 26.04 hosted runner, Docker service on Linux amd64.
- PostgreSQL `16.16 (Debian 16.16-1.pgdg12+1)` reported server version number `160016`.
- OCI index/image identity:
  `sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37`.
- PostgreSQL published only as `127.0.0.1:5432` on the ephemeral runner.
- Separate generated CI credentials for bootstrap, migrator, runtime and future audit-append roles.
- Alembic revision `20261215_0001` applied through the migrator, which explicitly assumes the
  non-login `cdos_schema_owner` role.

## Implemented controls

| Boundary | Implemented behavior |
| --- | --- |
| Ownership | Non-login schema owner owns tenant tables; runtime is not an owner or member |
| Runtime role | Login, `NOINHERIT`, non-superuser, no role/database creation, replication or `BYPASSRLS` |
| Schema | Public creation revoked; runtime receives schema usage and table CRUD only |
| Tenant keys | Composite tenant/resource primary and foreign keys prevent cross-tenant references |
| RLS | Enabled and forced on every tenant table with matching `USING` and `WITH CHECK` policies |
| Context | Parameterized `set_config` is transaction-local; missing context resolves to no tenant |
| Pooling | Rollback and returned pooled connections do not preserve tenant context |
| Privilege | Runtime DDL and `TRUNCATE` fail; migration and future audit identities remain separate |

## Test result

The hosted suite collected and passed 23 tests: 15 unit/API/artifact tests and eight PostgreSQL
integration tests. Database tests covered:

1. role attributes, table ownership and owner/runtime separation;
2. enumeration proving enabled and forced RLS on both tenant tables;
3. missing and wrong tenant context for reads and writes;
4. tenant-scoped list, update and delete behavior;
5. cross-tenant composite foreign-key rejection;
6. single-connection pool reuse and exception rollback cleanup;
7. concurrent tenant-A and tenant-B transactions; and
8. runtime denial of `TRUNCATE` and `ALTER TABLE`.

Dependency audit reported no known vulnerabilities at execution time. That result is time-bound.
The first migration attempt failed closed because its search path selected an unowned system
schema. The corrected configuration uses the owner-controlled `public` schema before
`pg_catalog`; public schema creation remains revoked from `PUBLIC` and runtime.

## Remaining limitations

- The local workspace had no container runtime, so `compose.yaml` was not executed.
- Backup/restore, audit persistence, revocation during worker execution, cancellation, load and
  failure-injection tests are later G1 packages.
- Independent security review is still required before G1 acceptance.
- CI role credentials are generated synthetic run-scoped values, not a production secret design.
