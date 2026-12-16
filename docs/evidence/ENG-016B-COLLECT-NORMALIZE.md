# ENG-016b evidence: collection feeds normalization through a sealed batch

**Status:** bounded tested pass (automated local), 2026-12-16. Independent review is outstanding; this is not acceptance, and nothing here claims compliance, certification or independent review.
**Trace:** V04, V05, V07, V10; S01, S07. Closes ENG-016 Gap 1 ([ENG-016 evidence](ENG-016-DEMO-ADVERSARIAL.md)). Depends on ENG-007, ENG-008, ENG-012, ENG-013 and ENG-014.

## Design

The hand-off has three steps:

1. **Seal with the job.** For a sample result in a data state (complete or partial), the worker hands the full verified result to `JobService.record_query_result` (a `BatchSource`, never a ready-made batch). The service derives the capped `CollectionBatch` itself (`src/cdos/collection/batch.py`) and seals it as `collection_batch` evidence in the same transaction that finishes the job, and stores the reference (`batch_evidence_id`, `batch_digest`) on the job row. The job succeeds with its batch or not at all. The step is audited as the job transition `collection_batch_sealed`.
2. **Load by reference.** The normalizer receives a `BatchRef` (job ID, evidence ID, content digest), never rows. `load_batch` (`src/cdos/collection/consume.py`) reads through the audited ENG-008 read, which takes the tenant from the principal, checks clearance and verifies the seal. It then checks the kind, the job, the expected digest and the tenant named in the content. Any mismatch is `BatchRejected` with a stable reason, and nothing is normalized.
3. **Normalize and cite.** The explicit bridge (`src/cdos/collection/bridge.py`) maps adapter rows to the harness native contract. The existing approved-mapping normalizer runs over them, producing one event per stored row. Health receives the batch as its result, and `result_ref` cites `collection-batch:<batch digest>:normalized:<normalized digest>`.

### Batch contract

- **Bounds:** at most 100 rows and 16,384 canonical bytes (the ENG-008 caps).
- **Truncation:** rows that do not fit are left out, and the batch is marked `partial` with `row_limit` or `byte_limit`. A truncated batch is never complete. Admission measures the final partial envelope, including the truncation markers, so the kept prefix is the largest one that fits as sealed.
- **Encoding:** dotted field names are listed once, and rows use positional keys (`f0`, `f1`, ...). A missing value is an absent key and an explicit null stays null. Floats are stored as tagged decimal strings, because evidence excludes floats.
- **Labels:** classification `internal`, retention `eval_30d`.
- **Binding checks at seal time:** the job service requires the full result's scope to equal the job's own query scope. It recomputes the whole summary from that result and requires it to equal the stored summary: row digest over all returned rows, counts, state, partial reasons, retrieval time and both source-time bounds (both absent is accepted). Only then does it derive the batch, so truncated batches cannot carry substituted rows. A mismatch is the audited denial `collection_batch_invalid`, and nothing is stored.
- **Generic seal refused:** `EvidenceService.seal` refuses the `collection_batch` kind (`collection_batch_job_only`).
- **Failed, denied, cancelled or non-sample jobs** produce no batch. If a data result cannot be encoded, the job fails with `result_rejected` rather than succeeding without a batch.
- **Storage** (migration `20261216_0016`):
  - one batch per job, through a partial unique index;
  - the job's batch reference is written only on the running → succeeded transition and is immutable afterwards (trigger);
  - the retention record class `evidence_collection_batch` is added.
- **No foreign key:** the job reference has no FK to the evidence row, so that ENG-024 disposition of an expired batch stays possible. A job that has a batch reference whose evidence was disposed or is missing does not read as "no batch": `load_batch` raises `EvidenceDenied` (`evidence_not_found`, audited), and the caller must handle that failure. "No batch" means only a job without a reference (`BatchRef.from_job` returns None).

### Datasets: mapped, not merged

The adapter sample (flat, dotted OCSF-like fields) and the F01 natives (nested vendor-shaped records) stay separate datasets. **No fixture file or digest changed.**

The bridge `cdos.bridge.fixture-network.harness-native` version 2 maps the adapter fields to the harness native paths:

| Adapter field | Native path |
| --- | --- |
| `time` | `event_time` |
| `src_endpoint.ip` | `src.ip` |
| `src_endpoint.port` | `src.port` |
| `dst_endpoint.ip` | `dst.ip` |
| `dst_endpoint.port` | `dst.port` |
| `connection_info.protocol_name` | `protocol` |
| `disposition` | `action` |
| `traffic.bytes_out` | `bytes_out` |
| `traffic.bytes_in` | `bytes_in` |
| `observer.name` | `observer.observer_id` |

The profile requires a `record_id`, which the adapter does not provide. The bridge assigns it from the row content as `row-<first 24 hex of SHA-256 over the canonical row>`, and labels it as a collection-assigned identifier, not a source value. Identical source rows therefore get the same ID and remain detectable as duplicates. (Version 1 used the row position, which made every row distinct; changed after review.) `receipt_time` has no adapter field, so it stays absent (receipt delay unknown). Unbridged fields are kept under `collection` and reported as unmapped. The F01 natives remain the ENG-009/013 normalization fixture.

**Authorization:** the runtime worker gains no new policy grant. Sealing happens inside its existing ASSESS path on the job. Reads go through the ordinary audited evidence read, which needs analyst clearance or higher for internal content.

## Executed checks

- **Lint and types:** `uv run --frozen ruff check .` passes, and `uv run --frozen mypy src` passes (187 files, after rebasing onto ENG-041/042). The demo script passes `mypy --strict` with `MYPYPATH=src`.
- **Unit tests** (after the final rebase): `test_collection_batch` (11 cases, including the review fixes), `test_jobs`, `test_fixture_adapter`, `test_evidence`, `test_retention`, `test_audit`, `test_repository_artifacts`: **179 passed.** `test_api` and `test_workspace_api`: **53 passed** (route counts unchanged; this package adds no routes).
- **New integration tests** (PostgreSQL 16.16 at the pinned digest, own container on a random loopback port, since removed): `tests/integration/test_collection_batch_eng016b.py`: **8 passed, 0 skipped** (rerun after the CodeRabbit fixes, on the 0015 → 0016 chain). `test_fixture_query_job`, `test_adversarial_eng016` and `test_durable_jobs` were also rerun: **38 passed.**
- **Affected existing integration suites:** `test_adversarial_eng016`, `test_fixture_query_job`, `test_durable_jobs`, `test_evidence_records`, `test_retention_db`, `test_health_evidence`: **70 passed, 0 skipped** (run before the final rebase; not rerun locally).
- **Migration:** chained to `20261216_0015` (ENG-041). Upgrade 0015 → 0016, downgrade to 0015 and upgrade again, with a single head.
- **Full suite:** not run locally. **Hosted CI runs the full suite on the pull request and is authoritative.**
- **Demo:** one run on a fresh migrated database; output in [DEMO.md](../DEMO.md).

| Test | IDs |
| --- | --- |
| `test_two_tenant_chain_collects_seals_normalizes_and_cites` | V05, V10, S01, S07 |
| `test_partial_job_gives_a_partial_batch_and_partial_health` | V04, S07c |
| `test_failed_job_has_no_batch_and_health_stays_unknown` | V07, S09a |
| `test_tampered_batch_is_detected_by_seal_and_by_reference_digest` | S07d, S04b |
| `test_cross_tenant_batch_reference_reads_as_missing` | S01b, S02c, S12 |
| `test_batches_are_job_sealed_only_one_per_job_and_immutable` | S04, S07 |
| `test_job_service_refuses_a_batch_that_does_not_match_the_job_result` | S07, S09 |
| `test_chain_replays_deterministically` | V10 |

Machine-readable records: `evidence/manifests/*-eng016b-pass.json` (V04, V05, V07, V10, S01, S07).

## Review fixes (Codex on #49)

- **P2, truncation boundary:** adding the partial markers could push a batch that fitted back over 16,384 bytes, and the job then failed with `result_rejected`. The batch now gives back trailing rows until the marked batch fits. Tested with a width sweep that reaches the give-back case.
- **P2, duplicates:** positional record IDs made repeated source rows distinct after normalization, hiding duplicates. Bridge v2 derives `record_id` from the row content. Tested: two identical rows give two accepted events with one event digest.
- **P1, roadmap:** not applied. `ROADMAP.md` was out of scope for this package by maintainer instruction; reconciling it is left to the maintainer.

## Review fixes (CodeRabbit on #49)

- **Truncated batches bypassed row verification:** the worker supplied the batch, and for a truncated batch only the row count was checked. Now the worker hands over the full result, and the job service binds it to the summary and derives the batch itself. Tested: a truncated batch with a substituted row is denied (`collection_batch_invalid`), and nothing is stored.
- **Time bounds not compared:** retrieval time and both source-time bounds must now equal the job summary (both absent is accepted). Tested with a shifted `retrieved_at` and a shifted `latest_event_at`.
- **Admission sizing:** admission now measures the final partial envelope. Tested with the 70-row example (65×230, 1×82, 4×230): the largest fitting prefix is kept, and one more row would exceed the cap.
- **CHECK:** a non-null `batch_evidence_id` now also requires `batch_digest IS NOT NULL`. Tested: clearing the digest is a check violation, even with triggers disabled.
- **Doc correction:** a job with a reference to disposed or missing evidence raises `EvidenceDenied` on load. "No batch" means only a job without a reference.

## Behaviour changes in the demo

The health input is now the collected rows, not the F01 sample, so the demo results moved:

| | Tenant A `edge-fw-01` | Tenant B `edge-fw-01` |
| --- | --- | --- |
| Normalized (before → after) | 5/8 → 10/11 accepted | 3/5 → 12/12 accepted |
| `adequate` (before → after) | `no` → `unknown` | `no` → `yes` |

- **Tenant A:** the result and the batch are both partial, so adequacy cannot be decided.
- **Fewer findings:** the adapter sample lacks the F01 defect records (malformed timestamps, missing participants). So `time_quality_defect` no longer appears, and `field_required_missing` drops from two to one for tenant A and from two to none for tenant B. The throttled source still yields `source_observation_unknown`, and no finding claims verified zero.
- **Summary digest:** the new digest is `e9af95c6…beacf` (bridge v2).

## Limitations

- **Tamper scope:** detection relies on the stored digests and the job's reference digest. A privileged actor who can rewrite both the batch and the job row is not addressed; that is a REG-04/07 later gate.
- **Re-seal path:** loading a succeeded job's disposed (ENG-024) or missing batch raises `EvidenceDenied`; it is not reported as "no batch". There is no re-collection or re-seal path, and the demo does not handle this case.
- **Sample only:** aggregate and metadata jobs produce no batch.
- **Catalog:** the harness profile and mapping are still promoted in memory (ENG-016 Gap 2).
- **Environment:** Python 3.13.9 locally (pin 3.13.18), development identities and synthetic data only.
- **Review:** no independent review.
