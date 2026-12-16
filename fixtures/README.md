# Synthetic fixtures

Fixtures in this repository are independently authored and contain no customer telemetry,
credentials, private research, gated vendor documentation, malware or production identifiers.
Every fixture requires a versioned manifest with source-semantic assumptions, fixed time window,
expected and negative outcomes, data classification and applicable test IDs.

## Layout

- `manifests/` holds two kinds of manifest:
  - **Design manifests** (`network-traffic-v1.json`, `ai-operation-v1.json`) have no
    `manifest_version` and describe approved designs without records. The harness lists them
    but never loads them as data.
  - **Record manifests** (`manifest_version: cdos-fixture-manifest-v1`) point to a records file
    and an expected-output file by relative path and SHA-256. The ENG-009 harness
    (`tests/harness/manifests.py`) validates the contract and rejects traversal, absolute
    paths, symbolic links, files over 5 MiB, digest mismatches, unknown tenants, non-UTC or
    reversed windows, and any manifest claiming real data, model execution or external network.
- `records/<family>/` holds independently authored synthetic records.
- `expected/<family>/` holds hand-authored expected outputs (test oracle specifications).

## Current record fixtures (ENG-009)

| Fixture | Tenant | Records | Negative cases |
| --- | --- | --- | --- |
| `F01-network-traffic-tenant-a-v1` | synthetic tenant A (`tenant-a.example`) | 8 | invalid timestamp, ambiguous timezone, missing destination, out of window, optional null, unmapped field, complete zero, partial (row cap), cross-tenant, wrong role/operation, revoked/expired/unverified identity |
| `F01-network-traffic-tenant-b-v1` | synthetic tenant B (`tenant-b.test`) | 5 | malformed address, missing observer, non-UTC offset preserved, translated destination kept separate, complete zero, partial, cross-tenant, wrong role, revoked/expired/unverified identity |

Rules: fixed UTC reference clock `2026-01-15T12:30:00Z`; addresses only from 192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32; host names only under `.example`, `.test`
or the reserved example domains; invented identities. `tests/test_synthetic_harness.py` scans
every file in this directory for other addresses, domains and secret patterns.

The F01 records follow a harness record contract, not a reviewed product profile or OCSF
mapping. A manifest is not proof that a live vendor connector or OCSF mapping works; profile and
mapping review remain ENG-010/ENG-013 work.

## F08 profile revision fixtures (ENG-019)

`f08/` holds documentation source manifests (`manifests/`) and CDOS-authored, metadata-level
snapshots (`snapshots/`) for the fictional Synthetic Firewall profile. Snapshots summarise field
paths, types, roles and conditions only; they contain no vendor text (`contains_vendor_text:
false`). `f08/manifest.json` lists the scenarios (updated/deprecated field, changed digest,
unreviewed candidate, rejected import, rollback/replay, deprecated event family) and the
snapshot SHA-256 values. Tests: `tests/test_doc_lifecycle.py`.
