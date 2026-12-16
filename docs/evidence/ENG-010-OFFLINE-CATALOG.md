# ENG-010 offline approved catalog verification

**Executed 2026-12-15 UTC (local) | Code commit `aa8206767aac852fe3701ed3cf57fc873176bedb` | Result: bounded tested pass for the catalog contract.**

Traceability: ENG-010, TEL-001, TEL-009 (catalog portion), KNOW-001 (metadata portion), REG-07,
REG-10; V01 pass, V09/V12/S07b/S10a partial (blocked overall). This is not G1 completion,
independent acceptance or an approved profile release. Maintainer authorization covers synthetic
implementation only; independent review is outstanding.

## Implemented boundary

- `src/cdos/catalog/`: frozen `ProfileVersion` and `MappingVersion` revisions. A profile records
  vendor, product, product versions, editions, event family, native format and cadence, plus
  documented conditions and native fields. Each field has a layer (native event,
  collection/storage or transport/process), a semantic role, a type, a conditionality with a
  required condition text, timestamp semantics and edition scope. Each revision also carries
  source references, a review state and a SHA-256 content digest over canonical JSON.
- Source references are pointers only: an https URL, publisher, retrieval date, access and rights
  (`cdos_original`, `open_license` with SPDX, `metadata_only` without snapshot, `unknown`).
  `restricted` is refused outright and `unknown` cannot be approved. No vendor text is stored.
- Lifecycle: `promote`, `reject` and `retire` append a new revision; earlier revisions are
  never rewritten. Authors cannot review their own records. `superseded` is derived, not stored.
  `Catalog` validates contiguous chains, allowed transitions, digests and mapping references
  (an approved mapping needs an approved profile revision). It offers exact-revision replay
  (`get`) separately from new use (`require_approved`, `current_approved`). New use of a mapping
  also requires its pinned profile revision to be *effectively* approved, so retiring or
  superseding that profile revision withdraws the mapping from new use; `get` still returns both.
- `load_approved_catalog()` takes no path and reads only the packaged `approved/` directory with
  no network access. Manifest entries must sit at their canonical relative path. Traversal,
  absolute paths, backslashes, symlinks, non-regular files, files over 256 KiB, a file SHA-256
  mismatch and a content-digest mismatch are all rejected. The manifest must declare Apache-2.0
  and `contains_tenant_data: false`.
- JSON Schemas: `schemas/catalog/{catalog-manifest,profile-version,mapping-version}-v1.schema.json`,
  generated from the models; a test fails on drift. Cross-field rules live in the models only.
- First entry: `synthetic-firewall.network-traffic` r1, a CDOS-original fictional product
  (17 fields, two editions, two versions), status **candidate**. This document is its source
  reference. Address-translation fields are scoped to the enterprise edition to exercise
  version/edition rules.
- No migration. The catalog is a packaged, read-only, tenant-agnostic offline store. Tenant-scoped
  approval/use persistence is deferred to ENG-011 (source binding) and ENG-019 (lifecycle).

## Executed checks

Local run, Python 3.13.9, PostgreSQL 16.16 pinned image on 127.0.0.1. Preflight, role
provisioning and `alembic upgrade head` (head `20261215_0002`, unchanged) passed.
`uv run pytest`: **115 passed** (53 catalog tests, 46 other unit tests, 16 PostgreSQL integration
tests). `ruff check .` and `mypy src` (strict) passed.

Review fix round (2026-12-15, after code commit `aa82067`): mapping new-use eligibility now
follows the pinned profile revision's effective status. `uv run pytest tests/test_catalog.py`:
**57 passed** (4 added: approved, retired-profile, superseded-profile and pending-candidate cases).
Full suite without the database: **103 passed, 16 skipped** (integration skipped; the container
was already removed). `ruff check .` and `mypy src` passed. The fix touches only in-memory
accessors, not persistence; the 16 integration tests were not re-run. `uv build` wheel contains both
`cdos/catalog/approved/*.json` files; a test guards the wheel configuration.

| Test group | Bounded result | Deferred |
| --- | --- | --- |
| V01 | 19 invalid-record cases, 7 refused promotions, superseded/retired preservation, version/edition rules, mapping withdrawn when pinned profile retired/superseded | Approved shipped profiles; auth/cloud families (ENG-017) |
| V09 | Immutable revisions, append-only decisions, replay lookup | Snapshot import, diff, stale flag, rollback (ENG-019) |
| V12 | Rights/metadata-only/licence enforcement on references | OCSF/ATT&CK import (ENG-013/020) |
| S07b | File and content tamper detected, unapproved use refused | Native/schema input quarantine (ENG-013) |
| S10a | Fixed-directory offline load, no network, path/size controls | Package/image/standards register; signed releases |

## Limitations

- Python 3.13.18 is not installed locally and was not installed. The run used 3.13.9; hosted CI
  is the authoritative pinned run.
- SHA-256 digests detect accidental or unprivileged change only. They are not signatures and do
  not protect against a privileged repository writer. Rights values are author-declared.
- No API endpoint, audit event or tenant binding for catalog use exists yet. No approved profile
  ships, and no OCSF mapping is defined until ENG-013 validates attributes against the pinned
  artifact.
