# Dependency and artifact baseline

**Captured 2026-12-15 | P0.9 G0/G1 scaffold | Exact lock: `uv.lock`.**

This is build provenance for the initial synthetic evaluation scaffold, not a long-term support
promise or production approval. Runtime and development dependencies are resolved with uv and
locked with hashes. Changes require review, a new lock, tests, vulnerability review and updated
SBOM. Runtime dependency downloads are not permitted.

## Runtime and schema artifacts

| Component | Pin / identity | Source and status | Decision |
| --- | --- | --- | --- |
| Python | 3.13.18 | Python.org security release; source-only security support through October 2028 | Initial runtime; exact uv-managed interpreter used for verification |
| Python OCI base | `python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3` | Docker Hub OCI index digest verified 2026-12-15 | Build candidate; container execution not tested in this environment |
| PostgreSQL | 16.16 | Supported major through November 2028 | Initial persistence target |
| PostgreSQL OCI | `postgres:16.16-bookworm@sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37` | Docker Hub OCI index digest verified 2026-12-15 | Executed on Linux/amd64 in hosted CI; DB role/RLS suite passed. Local Compose remains unexecuted |
| OCSF | tag `1.10`, commit `2d209039d9c476ab76e83fb58b6f99374d40a994` | Official `ocsf/ocsf-schema`, Apache-2.0 | Metadata pinned; archive SHA-256 `59d2ca6f6419fb92d0521e9c188350ace7a9819e1d757854bc17352930f4f8db` matches the tag archive `https://github.com/ocsf/ocsf-schema/archive/refs/tags/1.10.tar.gz` (the commit-archive URL `.../archive/2d209039….tar.gz` returns a different digest and was not used). Targeted subset (network_activity 4001, authentication 3002, api_activity 6003; 137 objects, 21 types) imported to `schemas/ocsf/1.10.0/` with LICENSE/NOTICE and per-file digests; bounded validator `cdos.schema.ocsf` (see [G0-05 evidence](evidence/G0-05-OCSF-TARGETED-IMPORT.md)); independent review pending |
| MITRE ATT&CK Enterprise | 20.1 (ATT&CK spec 3.3.0, STIX 2.1), tag `v20.1`, commit `f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7`, file `enterprise-attack/enterprise-attack-20.1.json` | Official `mitre-attack/attack-stix-data`; bundle SHA-256 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` (55,277,605 bytes), retrieved 2026-12-15; MITRE ATT&CK Terms of Use (not Apache-2.0), copyright notice and license text must accompany copies | Minimized subset packaged at `src/cdos/knowledge/attack/data/` with NOTICE and manifest (output SHA-256 `1a211bce953fd5b5fdaa224901237dd599cd3d1d333a93a304e7069a084e332d`); see [G0-06 evidence](evidence/G0-06-ATTACK-KNOWLEDGE-IMPORT.md). Independent review outstanding |
| NIST CSF 2.0 (OSCAL catalog) | CSF 2.0 (published 2024-02-26), OSCAL catalog version 1.2.1; `usnistgov/oscal-content` tag `v1.6.0`, commit `f0de6d8d8c059d374f15e0ae07508d82e370fc1d`, file `nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json` | Official NIST repository; SHA-256 `0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2` (341,930 bytes), retrieved 2026-12-15; US government work, public domain in the US, CC0 1.0 worldwide (repository LICENSE.md) | Minimized subset (IDs, titles/outcome sentences, hierarchy, withdrawn status) packaged at `src/cdos/knowledge/controls/data/` with NOTICE and manifest (output SHA-256 `e87f7ced325bac9f3a9fe7cdc298bfdd02f9d9038e401993ce52da90e8f5f92c`); see [ENG-039 evidence](evidence/ENG-039-COMPLIANCE-CONTROLS.md). The CSRC CPRT export returned HTTP 503 on 2026-12-15 and was not used. Independent review outstanding |
| NIST SP 800-53 Rev. 5 (OSCAL catalog) | Release 5.2.0 (2025-08-27); same repository tag and commit, file `nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json` | Official NIST repository; SHA-256 `64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb` (10,448,237 bytes), retrieved 2026-12-15; US government work, public domain in the US, CC0 1.0 worldwide | Minimized subset (IDs, titles, family/control/enhancement hierarchy, withdrawn status and targets; no statement, guidance, parameter or assessment text) packaged alongside (output SHA-256 `d139e3c33d4b72316897c6acfa5856a1bd5adc763e8db1b012c973f053501f0c`). Independent review outstanding |
| uv | 0.13.15 | Installed execution tool | Lock/sync/export tool; CI action pinned separately |

OCI values are multi-platform image-index digests. Platform-specific child manifests are selected
by the container runtime and must be captured in deployment evidence. A digest identifies bytes;
it does not establish vulnerability-free or approved status.

## Direct Python dependency bounds and resolved versions

| Purpose | Declared bound | Resolved in initial lock |
| --- | --- | --- |
| API | FastAPI `>=0.168,<0.169` | 0.168.1 |
| Validation | Pydantic `>=2.12,<3` | 2.14.4 |
| Settings | pydantic-settings `>=2.12,<3` | 2.16.4 |
| Persistence contracts | SQLAlchemy `>=2.0,<2.1` | 2.0.59 |
| Migrations | Alembic `>=1.17,<2` | 1.20.1 |
| PostgreSQL driver | psycopg binary `>=3.3,<4` | 3.3.10 |
| Evaluation server | Uvicorn standard `>=0.38,<0.39` | 0.38.0 |
| Tests | pytest `>=9,<10`, pytest-asyncio `>=1.3,<2`, HTTPX `>=0.28,<0.29` | 9.2.0, 1.5.0, 0.28.1 |
| Quality/security | Ruff, mypy, pip-audit, CycloneDX BOM | 0.14.14, 1.20.2, 2.10.1, 7.6.0 |

Transitive versions and artifact hashes are authoritative in `uv.lock` and `requirements.lock`.
The generated CycloneDX SBOM is at `artifacts/public/sbom.cdx.json`. The initial `pip-audit`
execution found no known vulnerabilities on 2026-12-15; this is a time-bound tool result, not a
guarantee. License and notice review remains required before external binary distribution.

## Build and CI provenance

- GitHub Actions permissions are read-only; checkout and setup-uv actions are pinned to full
  commit SHAs. The workflow has no deployment or customer secrets.
- Build inputs are `pyproject.toml`, `uv.lock`, `requirements.lock`, source and the pinned Python
  runtime. Docker installs hash-locked runtime requirements, then the local package without
  resolving additional dependencies.
- The local environment had no Docker daemon. The Dockerfile and Compose configuration are
  unexecuted and must not be described as tested. The pinned PostgreSQL service, migrations,
  separated roles and RLS tests executed in hosted CI only.
- The current foundation implements the initial PostgreSQL tenant/resource schema, development
  identity boundary and protected audit storage (see [database isolation evidence](evidence/ENG-003-DATABASE-ISOLATION.md),
  [identity evidence](evidence/ENG-004-IDENTITY-AUTHORIZATION.md) and [audit evidence](evidence/ENG-005-PROTECTED-AUDIT.md)).
  It makes no external model or vendor connection and does not implement a live connector or source
  write. Durable jobs, evidence/export integration, local container execution and independent
  acceptance remain outstanding. The [roadmap](../ROADMAP.md) records the latest scoped CI checkpoint.
