# ENG-007 durable jobs and transactional audit verification

**Executed 2026-12-15 UTC | Commit `89b9dbe54a8a4ac95f90132bd270e687291bfbdf` | Result: tested pass for the bounded synthetic scope.**

Traceability: ENG-007; V04 (bounded state subset), S01b/S01d, S04a/S04c, S09a/S09b, F10 job/audit;
REG-01/04/09; POL-02/07; TM-04/11/16. Maintainer (g-baskin) authorized G1-G3 synthetic-only work.
Independent security review has not been performed. This is not G1 completion or acceptance.

## Implemented boundary

- Migration `20261216_0003` (down_revision `20261215_0002`): tenant-scoped `job_run` with enabled
  and forced RLS, runtime grant SELECT/INSERT/UPDATE only (no DELETE/TRUNCATE), closed job type and
  status sets, per-tenant unique idempotency key, bounded JSONB parameters (16 KiB) plus digest,
  policy/catalog version captured at submit, attempt cap (at most 2), lease owner/expiry, fencing
  token, deadline (at most 30 s), bounded error code, immutable submitter snapshot. A BEFORE UPDATE
  trigger blocks changes to identity, parameters, versions and deadline, decreasing fencing/attempt
  counters, and leaving succeeded/cancelled.
- `src/cdos/jobs/models.py`: `JobSubmission` (no tenant/principal/status fields) whose parameters
  reference the ENG-006 `QuerySpec`; closed `JobType` (`synthetic_noop`; `fixture_query` reserved
  and denied until ENG-012), `JobStatus`, `JobErrorCode`, denial and transition codes.
- `src/cdos/jobs/service.py` `JobService`: `submit` (idempotent; conflicting reuse denied; per-tenant
  queue quota 5), `get`, `lease` (`FOR UPDATE SKIP LOCKED`, per-tenant advisory lock, active quota 1),
  `start`, `heartbeat`, `complete`, `fail` (worker codes only), `cancel`, `retry` (cap,
  deadline, non-retryable codes), `expire_stale_leases` (requeue within cap, else time out). Lease,
  start and complete re-check the worker, the on-behalf-of submitter identity and policy, and the
  captured versions; a failed re-check fails the job (`authorization_revoked` / `version_changed`).
  Stale fencing tokens and cross-tenant leases are denied without changing the job.
- Every transition and denial writes decision/outcome audit records on the same connection and
  transaction. An audit write failure rolls the transition back (`JobAuditUnavailable`); a denial
  stays denied even if its audit cannot be written. Foreign or unknown job IDs are recorded as
  `redacted` with no resource ID.

## New privilege pattern: needs security review

Same-transaction audit requires the runtime connection to append audit rows. Instead of granting
`cdos_audit_append` membership or a table privilege, the migration adds a `SECURITY DEFINER`
function `cdos_append_job_audit` owned by `cdos_schema_owner` with `search_path = pg_catalog,
pg_temp`, EXECUTE revoked from PUBLIC and granted only to `cdos_runtime`, plus an INSERT-only RLS
policy for `cdos_schema_owner` limited to the transaction tenant and resource types `job`/`redacted`.
`cdos_audit_append` is unchanged and the runtime role still has no privilege on `audit_event`
(tested). Residual risk: a compromised runtime role can append, but not read, change or delete,
job-scoped audit rows for the tenant in its session context. This is a new pattern and requires
independent security review before acceptance.

## Executed checks

Local throwaway PostgreSQL 16.16 container (pinned digest, 127.0.0.1:5544, generated passwords kept
outside the repository): preflight pass, provisioning, `alembic upgrade head`, `downgrade -1` and
re-upgrade succeeded.

| Command | Result |
| --- | --- |
| `uv run pytest` | 339 passed, 0 failed, 0 skipped |
| `uv run pytest -m integration` | 37 passed (19 new ENG-007) |
| `uv run pytest -m "not integration"` | 302 passed (42 new ENG-007) |
| `uv run ruff check .` / `uv run mypy src` | pass / pass (39 files) |

Integration cases: schema/RLS/grant/definer boundary; runtime direct audit insert denied and
function rejects other tenant, other resource type and missing tenant context; trigger immutability;
idempotent submit and conflicting reuse; disabled type and queue quota; two concurrent workers (one
lease); SKIP LOCKED does not block; lifecycle and stale fencing token; lease expiry then reclaim with
the old attempt fenced off; expiry at cap times out; deadline not extended; cancel (role-gated,
fences the running worker); retry cap; reserved error codes; revoked submitter at lease and at
completion; revoked worker; catalog version change; cross-tenant read/claim/forged lease denied
with redacted audit; audit failure rolls back submit, lease and cancel.

**Toolchain deviation:** Python 3.13.9 and uv 0.9.13 locally; hosted CI (3.13.18 / uv 0.13.15) is
authoritative. `uv build`, `pip-audit` and SBOM generation were left to CI.

### Review fix round (PR #10)

Rebased onto `main` after PR #7 and #8 (migration head still `20261215_0002`; no conflicts). Fixes:
mypy no longer needs a `type: ignore` (explicit `cast(Any, ...)` for the parameter TypeAdapter);
the trusted clock is re-read after every blocking advisory or row lock, so a `complete()` that
resumes after its lease or deadline passed is denied (`lease_expired` / `deadline_exceeded`);
`expire_stale_leases` times out instead of requeueing when the tenant queue is at its cap of 5;
the requested deadline duration is part of the idempotency comparison. Three new integration
cases; with the clock refresh disabled, the two blocked-complete cases fail (mutation check).

| Command | Result |
| --- | --- |
| `uv run pytest` | 360 passed, 0 failed, 0 skipped |
| `uv run pytest -m integration` | 40 passed (22 ENG-007) |
| `uv run pytest -m "not integration"` | 320 passed |
| `uv run ruff check .` / `uv run mypy src` | pass / pass (41 files) |

Fresh throwaway container, provisioning, `upgrade head`, `downgrade -1` and re-upgrade succeeded.
The manifests still reference the first-round commit; this round's commit is recorded in git.

Manifests: `evidence/manifests/S01d-eng007-pass.json`, `S04c-eng007-pass.json`,
`S09b-eng007-pass.json`, `V04-eng007-blocked.json`.

## Limitations

- No job execution: `synthetic_noop` is a test type; fixture execution and connector-time budget
  enforcement belong to ENG-012. No HTTP endpoint or separate worker process yet.
- Global caps from the validation plan (2 active, 20 queued) are not enforced; forced RLS hides other
  tenants from the runtime role. Per-tenant caps are enforced.
- Times come from the injected application clock, not the database clock; clock-failure handling
  (S09d) is untested.
- The submitter is re-validated from a stored snapshot through the development identity provider;
  enterprise identity is out of scope.
- Audit-degraded state is an in-process flag only; no external health or incident channel.
- Independent review is outstanding, including for the SECURITY DEFINER pattern above.
