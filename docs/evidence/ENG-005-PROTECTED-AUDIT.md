# ENG-005 protected audit verification

**Executed 2026-12-16 UTC | Commit `90d2fb45b7435de6e4e293ee91f3a9a8bc6b6bf6` | Result: tested pass for the protected read-only audit boundary.**

Traceability: ENG-005, REG-01/02/04/09/12, POL-04/08, TM-01/03/07/09/16/17/18,
S04a–d (bounded subsets), S12a/c (bounded minimization/logging). This is not G1 completion,
independent acceptance, a production audit service or regulatory records compliance.

## Implemented boundary

- Audit records are immutable, typed envelopes with server-generated event/decision IDs, scoped
  UUID actor, membership, session, tenant, request, resource and optional run IDs, purpose, policy
  version, operation, phase, result, stable reason, classification and UTC event time. PostgreSQL
  supplies a separate ingest timestamp. The record format excludes raw request bodies, credentials,
  tool arguments, private reasoning, responses and exceptions. Cross-tenant denial records retain
  the requesting scope but suppress foreign resource and tenant identifiers.
- PostgreSQL migration `20261215_0002` adds the tenant-keyed `audit_event` table with forced RLS,
  a distinct INSERT-only `cdos_audit_append` role, no audit privileges for `cdos_runtime`, and a
  unique decision/phase constraint. The appender checks the dedicated role and never requests
  `RETURNING`. The transaction-local tenant context comes from the server-derived record.
- The content SHA-256 fingerprint supports comparison of the typed envelope. It is not a signed
  external checkpoint, a hash chain, WORM storage or protection against a privileged database owner
  or compromised append credential. The database owner remains trusted in this synthetic boundary.
- The read-only guard evaluates current policy and commits the decision before invoking the callback.
  It commits a successful/failed outcome before disclosing a result. A denial stays denied if its
  insert fails. If either required insert fails, no successful protected response is returned; a
  parameter-free warning and latched redacted readiness failure indicate degraded operation.
- `/api/v1/whoami` is now an audited self-read with canonical UUID identities. It returns a safe 503
  if audit injection is absent or the append fails. Cached principal roles, session binding, policy,
  purpose and lifetime are revalidated against the server-controlled identity provider. Anonymous or
  invalid credentials are rejected before a tenant is established; no tenant audit row is invented.
- The read guard rejects job creation/assessment, source writes and other mutating operations. It
  must not be reused around callbacks that perform external effects or durable state changes.

## Executed checks

[GitHub Actions CI run 10](https://github.com/g-baskin/Cyber-Defense-Operating-System/actions/runs/49688509721)
completed successfully against PostgreSQL 16.16 with loopback binding. All **62 tests passed**
(46 software tests and 16 PostgreSQL integration tests; eight of the latter cover ENG-005). Lint,
strict type checking, package builds and SBOM generation also passed. The dependency audit reported
no known vulnerabilities at execution time. This is time-bound, not a guarantee of vulnerability absence.

| Test group | Bounded result | Deferred coverage |
| --- | --- | --- |
| S04a | Attributable allowed/denied self/source-read decisions and correlated outcomes, safe role/policy recheck; tested | Durable job lifecycle and actual report/export operations |
| S04b | Dedicated append-only privileges, forced RLS, wrong/missing context, duplicate phase, immutable rows and digest equality; tested pass for this storage boundary | Independent external checkpoints, privileged tampering and restore/retention controls |
| S04c | Pre-append failure prevents callback, terminal failure prevents disclosure, denied operation stays denied, actual PostgreSQL role failure returns redacted 503; tested | Transactionally coupled jobs/exports, independent monitoring and recovery exercises |
| S04d | UTC normalization, event/ingest timestamp storage and request/decision/run correlation; tested | Source event/query timestamps, clock drift and source-quality reconciliation |
| S12a/c | Synthetic credential, tool arguments, result and exception sentinel excluded from record/error/warning; tested | Evidence/report exports, privacy impact, incident routing, retention and legal hold |

## Remaining limitations and next action

- The read-only guard is not a transactional job or export service. ENG-007 must couple durable job
  state/effect and audit through a reviewed atomic design; ENG-008/015 must verify actual evidence
  disclosure and export outcomes. No external or mutating callback is authorized.
- No public audit read, query, deletion or export API, independently privileged verifier, immutable
  external checkpoint, real-time monitoring channel, retention schedule or legal hold implementation
  exists. Readiness reports configured/observed failure, not a complete database health probe.
- Separate runtime deployment credentials, independent security review, actual Compose/network
  enforcement, recovery exercises and scoped regulatory operating evidence remain open.
- ENG-006 is next: typed, bounded vendor-neutral connector/query contracts; no live adapters.
