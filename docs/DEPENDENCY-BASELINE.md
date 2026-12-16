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
| Python OCI base | `python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3` | Docker Hub OCI index digest verified 2026-12-15 | Runtime base of the app image; container execution exercised locally by the ENG-025B launch check (see [evidence](evidence/ENG-025B-CONTAINER-LAUNCH.md)) |
| PostgreSQL | 16.16 | Supported major through November 2028 | Initial persistence target |
| PostgreSQL OCI | `postgres:16.16-bookworm@sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37` | Docker Hub OCI index digest verified 2026-12-15 | Executed on Linux/amd64 in hosted CI; DB role/RLS suite passed. Local Compose remains unexecuted |
| OCSF | tag `1.10`, commit `2d209039d9c476ab76e83fb58b6f99374d40a994` | Official `ocsf/ocsf-schema`, Apache-2.0 | Metadata pinned; archive SHA-256 `59d2ca6f6419fb92d0521e9c188350ace7a9819e1d757854bc17352930f4f8db` matches the tag archive `https://github.com/ocsf/ocsf-schema/archive/refs/tags/1.10.tar.gz` (the commit-archive URL `.../archive/2d209039….tar.gz` returns a different digest and was not used). Targeted subset (network_activity 4001, authentication 3002, api_activity 6003; 137 objects, 21 types) imported to `schemas/ocsf/1.10.0/` with LICENSE/NOTICE and per-file digests; bounded validator `cdos.schema.ocsf` (see [G0-05 evidence](evidence/G0-05-OCSF-TARGETED-IMPORT.md)); independent review pending |
| NIST AI RMF 1.0 (identifiers) | NIST AI 100-1, January 2023; `https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf`, SHA-256 `7576edb531d9848825814ee88e28b1795d3a84b435b4b797d3670eafdc4a89f1` (1,946,127 bytes), DOI 10.6028/NIST.AI.100-1, retrieved 2026-12-16 | Official NIST PDF; US government work, not subject to copyright in the US (17 U.S.C. 105) | 72 subcategory identifiers only (no text) in `src/cdos/ai_assurance/data/ai-framework-identifiers-1.0.0.json` via `scripts/ai_framework_import.py`; see [V17 evidence](evidence/V17-AI-FRAMEWORK-CATALOGS.md). Independent review outstanding |
| NIST AI 600-1 Generative AI Profile (identifiers) | NIST AI 600-1, July 2024; `https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf`, SHA-256 `6e73620ab6b64e90ef2c04bf0e0d6246185a2f4b1b13cab0df494496cff89b6a` (1,174,643 bytes), DOI 10.6028/NIST.AI.600-1, retrieved 2026-12-16 | Official NIST PDF; US government work (17 U.S.C. 105) | 213 suggested-action identifiers only; one misprint in the source (`GV4.3--001`) recorded as a normalization to `GV-4.3-001`. Independent review outstanding |
| MITRE ATT&CK Enterprise | 20.1 (ATT&CK spec 3.3.0, STIX 2.1), tag `v20.1`, commit `f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7`, file `enterprise-attack/enterprise-attack-20.1.json` | Official `mitre-attack/attack-stix-data`; bundle SHA-256 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` (55,277,605 bytes), retrieved 2026-12-15; MITRE ATT&CK Terms of Use (not Apache-2.0), copyright notice and license text must accompany copies | Minimized subset packaged at `src/cdos/knowledge/attack/data/` with NOTICE and manifest (output SHA-256 `1a211bce953fd5b5fdaa224901237dd599cd3d1d333a93a304e7069a084e332d`); see [G0-06 evidence](evidence/G0-06-ATTACK-KNOWLEDGE-IMPORT.md). Independent review outstanding |
| NIST CSF 2.0 (OSCAL catalog) | CSF 2.0 (published 2024-02-26), OSCAL catalog version 1.2.1; `usnistgov/oscal-content` tag `v1.6.0`, commit `f0de6d8d8c059d374f15e0ae07508d82e370fc1d`, file `nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json` | Official NIST repository; SHA-256 `0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2` (341,930 bytes), retrieved 2026-12-15; US government work, public domain in the US, CC0 1.0 worldwide (repository LICENSE.md) | Minimized subset (IDs, titles/outcome sentences, hierarchy, withdrawn status) packaged at `src/cdos/knowledge/controls/data/` with NOTICE and manifest (output SHA-256 `e87f7ced325bac9f3a9fe7cdc298bfdd02f9d9038e401993ce52da90e8f5f92c`); see [ENG-039 evidence](evidence/ENG-039-COMPLIANCE-CONTROLS.md). The CSRC CPRT export returned HTTP 503 on 2026-12-15 and was not used. Independent review outstanding |
| NIST SP 800-53 Rev. 5 (OSCAL catalog) | Release 5.2.0 (2025-08-27); same repository tag and commit, file `nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json` | Official NIST repository; SHA-256 `64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb` (10,448,237 bytes), retrieved 2026-12-15; US government work, public domain in the US, CC0 1.0 worldwide | Minimized subset (IDs, titles, family/control/enhancement hierarchy, withdrawn status and targets; no statement, guidance, parameter or assessment text) packaged alongside (output SHA-256 `d139e3c33d4b72316897c6acfa5856a1bd5adc763e8db1b012c973f053501f0c`). Independent review outstanding |
| uv | 0.13.15 | Installed execution tool | Lock/sync/export tool; CI action pinned separately |
| uv OCI (build stage only) | `astral/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027` | Docker Hub image published by Astral (`astral/uv`); index digest read with `docker buildx imagetools inspect` 2026-12-16; uv is licensed MIT OR Apache-2.0 (PyPI metadata for 0.13.15). `ghcr.io/astral-sh/uv` refused an anonymous token (HTTP 403) and was not used | ENG-025B: only the `/uv` binary is copied into the build stage to run `uv sync --frozen --no-dev` from `uv.lock`; not present in the runtime image |
| Node.js OCI (build stage only) | `node:22.17.0-bookworm-slim@sha256:b04ce4ae4e95b522112c2e5c52f781471a5cbc3b594527bcddedee9bc48c03a0` | Docker Hub official image; index digest read 2026-12-16; Node.js is MIT licensed (bundled components under their own licenses); version matches CI `setup-node` 22.17.0 | ENG-025B: builds `web/dist` with `npm ci` from `web/package-lock.json`; only the built static files reach the runtime image |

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

## Frontend web workspace

**Captured 2026-12-15 | ENG-023B scaffold (G0-04) | Exact lock: `web/package-lock.json`.**

Toolchain: Node.js 22.17.0 with its bundled npm 11.6.2 (local and CI; CI installs it through
`actions/setup-node` v7.2.0 pinned to commit `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce`).
`package.json` pins exact versions; `web/.npmrc` sets `save-exact=true`. The lock (version 3)
holds 212 packages with `sha512` integrity; SHA-256 of the committed lock
`8a015f87dad2921704611d627d0580251481e2bb4e45f8bc3722c833634b5a1e`. The browser bundle contains
only React, React DOM and their dependency `scheduler` 0.28.0. No UI kit, analytics, external font
or CDN; the built app loads only same-origin assets.

| Package | Version | License | Role | Lock integrity |
| --- | --- | --- | --- | --- |
| react | 19.3.1 | MIT | runtime | `sha512-QNhWdt7nrgVWWQG58QuGsAR3jv3Hbe4mb4vz7w2csnHavciZJgda1CPNaldF6eVxv90ud3jUXpKlHL69gO38yw==` |
| react-dom | 19.3.1 | MIT | runtime | `sha512-Y0bARz53lhEC1NMCASs0/j+faB/zqt3R8hpvg1e8+61ZVJ4UL0UdC4cBbXfZMcIuhrfgeILTLe+ZeBCavQPtKQ==` |
| vite | 8.4.4 | MIT | build | `sha512-UTXAyqEBRcwJNo562rfFirbxBDHRJg7RbYGBdSDsBp+UyZQqc3aOX39Mi0ga4gPT8T0/9w8lMTaDC/RTaJO+RQ==` |
| @vitejs/plugin-react | 6.3.1 | MIT | build | `sha512-kYc/mQZ8hnpFXNJXdrbm6kUbLya+V+Q5o3V2j06tR+4lVSyY9Pgx0eBw+eYTVseNUiMY2hr/3PM/EHVOYNKuHw==` |
| typescript | 6.0.3 | Apache-2.0 | build | `sha512-y2TvuxSZPDyQakkFRPZHKFm+KKVqIisdg9/CZwm9ftvKXLP8NRWj38/ODjNbr43SsoXqNuAisEf1GdCxqWcdBw==` |
| @types/react | 19.3.4 | MIT | types | `sha512-T+yZThgNTZ3fbdj82vUZZMO8JtHd6YiHXHhd65LkIyi8wrWmc3rMXgQsFM0M7AqNqkr+A0Yvvg9+Do6MlK5GbA==` |
| @types/react-dom | 19.3.0 | MIT | types | `sha512-ZI7bU42mZXXKHn/qNLEw2IrbiINU7X5+vfgdixBHkCNpYWXjKgfQ/P+uyGb5CjOLB9UcnTeg3rylQtV2hym44Q==` |
| vitest | 5.1.2 | MIT | test | `sha512-VIa2wXV208WraXUbzH+dQUrGcFpPuaiRA8HlhXS8R6/sy9cynw6OMqGj8fmAlH1hot7huTCtWUE14+FdXU3eLw==` |
| @testing-library/react | 16.3.3 | MIT | test | `sha512-Uo193NgQbPMz6lrrhtRQQFcMC6Re/ELLFbbuVL30WDlZxlpZf9/lMHTAVxPRLw1q1iu9OJmR1c2BLiENRstdBg==` |
| @testing-library/dom | 10.4.2 | MIT | test (peer of the above) | `sha512-yzr2S9HyAIdhz2/6qHgbs665Q7PKVcDF05vsOlHPxG1mo36gKVesdYVeDLnXgfjJ03CrKRk08knc6+E/9m8v2Q==` |
| jsdom | 29.1.1 | MIT | test | `sha512-ECi4Fi2f7BdJtUKTflYRTiaMxIB0O6zfR1fX0GXpUrf6flp8QIYn1UT20YQqdSOfk2dfkCwS8LAFoJDEppNK5Q==` |
| eslint | 10.17.0 | MIT | lint | `sha512-R1P81bAAOJ6qFbOHejCVcrTNSYJkXGLeCbl5Uv6nCUmJwZ5VhCMp/69aFerVxFLe2hfD14vudMFsI9JeLmoMgQ==` |
| @eslint/js | 10.0.1 | MIT | lint (recommended rules) | `sha512-zeR9k5pd4gxjZ0abRoIaxdc7I3nDktoXZk2qOv9gCNWx3mVwEn32VRhyLaRsDiJjTs0xq/T8mfPtyuXu7GWBcA==` |
| typescript-eslint | 8.76.0 | MIT | lint | `sha512-PWauS8t9tmFysH7JwtWPnRc7Pw2B+b8v6YvqCJJFu4q6Sl5j42yIU3eCopRdEuH+H6O19G9esYBn0A1Xlcbq0g==` |

Version choices: jsdom 29.1.1 rather than 31.x because 30+ requires Node 22.22.2 or later;
TypeScript 6.0.3 rather than 7.x because typescript-eslint 8.76.0 supports `<6.1.0`. No router
package: navigation uses the URL hash.

Transitive license counts from the lock: MIT 160, Apache-2.0 17, MPL-2.0 12, BSD-2-Clause 7,
ISC 7, BSD-3-Clause 3, BlueOak-1.0.0 3, MIT-0 2, CC0-1.0 1. All MPL-2.0 entries are
`lightningcss` and its platform binaries, a build-time CSS tool that is not shipped in `web/dist`.
`fsevents` (macOS-only, optional) is the only package with an install script.

`npm audit --omit=dev` and the full `npm audit` reported **0 vulnerabilities** on 2026-12-15; a
time-bound tool result, not a guarantee. No frontend SBOM is generated yet, and a license/notice
review of the built bundle remains required before external distribution.
