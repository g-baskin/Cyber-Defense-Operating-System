# G1 scaffold verification record

**Execution date:** 2026-12-15  
**Scope:** ENG-002 foundation, ENG-003 database boundary, ENG-004 synthetic development identity
boundary, ENG-005 protected read-only audit boundary, and ENG-029 AI contract subset. This is not G1 completion.

## Environment and artifacts

- Python 3.13.18 installed and selected by `.python-version`.
- uv 0.13.15 resolved 89 packages and created `uv.lock` with artifact hashes.
- PostgreSQL and Python OCI index digests were retrieved from Docker Hub. PostgreSQL executed in
  hosted CI on Linux/amd64; neither image was executed in the local workspace.
- OCSF tag `1.10` resolved to commit `2d209039d9c476ab76e83fb58b6f99374d40a994`.
  The downloaded tag archive SHA-256 was
  `59d2ca6f6419fb92d0521e9c188350ace7a9819e1d757854bc17352930f4f8db` and its license header was
  verified as Apache-2.0. The archive is not vendored.

## Executed checks

| Check | Result | Boundary / limitation |
| --- | --- | --- |
| `uv lock --check` | Pass | Confirms lock consistency only |
| `uv run ruff check .` | Pass | Static lint rules configured in `pyproject.toml` |
| `uv run mypy src` | Pass | Strict source-package type checking |
| `uv run pytest` | Pass: 15 tests | Unit/API/repository-artifact contract tests; no PostgreSQL/container/network enforcement test |
| `uv run pip-audit --skip-editable` | Pass: no known vulnerabilities reported | Time-bound advisory database result; editable CDOS package skipped |
| `uv build` | Pass | Built wheel and source archive locally; `dist/` is ignored and not released |
| CycloneDX environment SBOM generation/validation | Pass | Includes development environment components; not a production image SBOM |
| GitHub Actions `ci` run 8 on `e3d3cda` | Pass: 43 tests | Repeated lock sync, lint, type, audit, build and SBOM; included PostgreSQL isolation plus development identity/authorization tests |
| GitHub Actions `ci` run 10 on `90d2fb4` | Pass: 62 tests | Repeated lock sync, lint, type, dependency audit, build and SBOM; includes protected audit role/RLS, correlated decision/outcome and fail-closed API tests |

Initial scaffold build artifact SHA-256 values from the earlier `d8ffaf8` verification (not the
current tree and not released):

- wheel: `538465af0e7af4d2143849d385f93fc8dadc6dd543f02c533ecdf4892ef4463e`
- source archive: `d4bdf4aef1656bc1663e94aca5c5109e1dc0c65c2e1bc8402293d26ba73c0aef`
- CycloneDX SBOM: `72be68a54c040c4864b4672ef26e187754ea7cd563a676e5f6d6059e11129139`

## Verified behavioral assertions

- Minimal health responses disclose no internal diagnostics.
- Evaluation capabilities explicitly report external model, source-write and live connectors as
  disabled.
- Production mode rejects development identity configuration.
- Configuration rejects external model, source write, live connector and external runtime network
  enablement in P1.
- A tenant-A principal is denied access to a tenant-B resource by the deterministic policy layer.
- Model execution and source writes are denied.
- AI inventory records preserve unknowns without fabricating provider/model components.
- AI operation evidence rejects unexpected raw prompt fields and contains no private reasoning
  field.
- PostgreSQL runtime is a non-owner, non-superuser role without `BYPASSRLS`, DDL or `TRUNCATE`.
- Forced RLS, composite tenant keys, missing/wrong context, pool reuse, rollback and concurrent
  tenant isolation passed against PostgreSQL 16.16.
- Development sessions resolve server-owned tenant membership, roles and purpose; missing,
  forged, expired and revoked identity fails closed with safe API errors.
- P1 refuses production mode unconditionally and unavailable/stale policy denies.
- The protected read-only audit guard commits decisions and outcomes, denies unrecorded disclosure,
  and writes through a dedicated INSERT-only role. See [ENG-005 verification](ENG-005-PROTECTED-AUDIT.md).

## Not executed / not verified

- Local Docker/Compose build, non-root runtime, healthcheck and network enforcement.
- Tenant backup/restore isolation and production database operations.
- Transactional job/mutation and actual export audit, independent checkpoints, durable jobs, evidence storage, fixtures, normalization,
  OCSF schema validation, reports, backup/restore and browser/UI.
- Live connectors, vendor credentials, model providers, model/agent execution or regulated data.

Tests not listed as executed remain `not_run`. This record must not be used as a production,
regulatory, isolation, availability or secure-container assurance statement.
