# CDOS System Architecture — P0.6

**Version 0.1 | 2026-12-15 | Proposed architecture; maintainer review pending.** No implementation, operational assurance, or approved regulated deployment is claimed.

Baseline: [PRD v0.2](../PRD.md), [telemetry knowledge](TELEMETRY-KNOWLEDGE.md), [vendor registry](VENDOR-DOCUMENTATION-REGISTRY.md), [regulated enterprise requirements](REGULATED-ENTERPRISE-REQUIREMENTS.md), [development rules](../AGENTS.md).

## 1. Architectural objective

CDOS is an operating layer for defensive intelligence, not a replacement for all SIEMs or a general-purpose autonomous agent. First prove the ability to assess documented, expected and observed telemetry, data quality and associated detection requirements using evidence. Build reusable, tenant-aware services and contracts so other capabilities can use the same evidence, identity and policy infrastructure. Development is self-hosted-first, customer-controlled, model-neutral and vendor-neutral. No mandatory paid services in the initial evaluation.

The initial architecture is a modular monolith: one versioned application with distinct modules and an API and worker process. It has logical control-plane and data-plane separation and explicit execution boundaries, not a distributed microservice platform. Extract services only when demonstrated isolation, load or availability requires it. A process boundary alone is not a security isolation guarantee.

## 2. Logical architecture

```mermaid
flowchart TD
  OP[Operator / Web workspace] --> API[CDOS API]
  IDP[Approved identity provider] --> API
  API --> AUTH[Identity context and policy enforcement]
  AUTH --> CAT[Versioned public catalog and profiles]
  AUTH --> INV[Tenant source inventory]
  AUTH --> JOB[Assessment job service]
  JOB --> DB[(PostgreSQL: scoped metadata, jobs, evidence, audit)]
  JOB --> W[Bounded assessment worker]
  CAT --> W
  INV --> W
  W --> ENF[Connector policy enforcement and budget]
  ENF --> FIX[Local synthetic fixture connector P1]
  ENF -. later controlled .-> EXT[Customer-authorized source adapters P2]
  FIX --> MAP[Normalize and validate evidence]
  EXT --> MAP
  MAP --> COV[Telemetry quality and coverage assessment]
  COV --> EVID[Evidence and findings]
  EVID --> DB
  AUTH --> AUD[Audit decisions and lifecycle]
  AUD --> DB
  DB --> REPORT[Authorized reports and exports]
  REPORT --> API
  AGT[Future governed agent runtime] -. typed requests only .-> AUTH
```

This diagram expresses logical interfaces, not a deployment claim. Each operation crossing a boundary must pass authorization and be auditable. No agent or arbitrary plugin directly obtains database or source credentials.

| Module | Responsibility / interface | First delivery |
| --- | --- | --- |
| Identity and policy | Authenticated principal, tenant membership, resource scope, roles, operation, purpose, allow/deny and reason | P1 development identity plus testable authorization; production federation later |
| Knowledge catalog | Reviewed, versioned product/event/field profiles; mappings; sources; documentation lifecycle; standards identifiers | P1 curated approved local snapshots |
| Source inventory | Declared source instances, scope, expected event families, owner and applicability | P1 |
| Connector contracts | Declare capabilities, source scope, permission, health, discovery/sample/aggregate operations and limitations | P1 fixture; P2 SDK/live adapters |
| Assessment/job service | Validate request, bind policy, create bounded repeatable run, status, cancellation, evidence links | P1 |
| Normalization | Preserve native reference, schema/mapping release, semantic loss and invalid/unknown values | P1 |
| Telemetry intelligence | Expected vs observed axes, quality/freshness, gaps and scoped detection requirements | P1 |
| Evidence and reporting | Typed observation, findings, report/export, redaction and integrity metadata | P1 |
| Audit | Attribution, decisions including denials, run correlation, event time, access/export outcomes | P1 |
| Context graph | Typed tenant-scoped asset/identity/source/owner/control relationship records; derived edges with provenance | P2; relational tables first |
| Standards and assurance | Scoped control profiles, assessment procedure, results, exceptions, POA&M and OSCAL export | P2+ |
| AI inventory and assurance | AI systems/use cases/providers/models/agents/tools/memory/evaluations, AI telemetry profiles and framework evidence | P1 schemas/synthetic evidence; P2 evaluation; P3 governed runtime |
| Agents and workflows | Typed tasks, non-human identity, tool allowlists, budget, evidence grounding, independent policy and approvals | P1 disabled policy contract; P2 registry/evaluation; P3 controlled runtime |

## 3. Proposed technology decisions

| ADR | Decision | Rationale / constraint |
| --- | --- | --- |
| ADR-001 Runtime | Python 3.13 candidate, FastAPI, Pydantic v2, OpenAPI; pytest and typed domain models | Security/data integration ecosystem and clear versioned contracts. Verify support, lock exact tested versions. No mandatory model SDK. |
| ADR-002 UI | API-first; thin React/TypeScript workspace after vertical slice API, accessible tables/filters and evidence drill-down | Use generated/tested API contract. No custom authentication or premature visual design. UI-001 remains P1. |
| ADR-003 Database | PostgreSQL 16 supported major candidate, SQLAlchemy 2 and Alembic migrations; JSONB only for constrained versioned envelopes | Relational integrity, tenant-scoped metadata, job and evidence records; not a full raw-log SIEM. Select current supported minor and image digest. |
| ADR-004 Topology | Modular monolith with separate API and worker deployment processes; PostgreSQL durable bounded job queue | Fewer service boundaries and operational dependencies; explicit contracts for later extraction. Avoid Redis, Kafka, Kubernetes and dedicated graph/vector stores until measured need. |
| ADR-005 Normalization | OCSF schema version 1.10.0 (upstream release tag 1.10, 2026-11-20) as P1 baseline | Record exact verified release artifact, digest, license and attribution before import; no auto-upgrade. Validate against versioned event schema. A later release requires reviewed mapping migration and replay. |
| ADR-006 Local packaging | OCI containers, Docker Compose for localhost synthetic evaluation; non-root runtime and controlled networks | No cloud account or paid model required. Compose demo is not a production deployment baseline; verify images, supply chain, limits and operating boundary. |
| ADR-007 Identity | Standard OIDC integration boundary and explicit role/resource policy; customer IdP later, local isolated development identity only | No home-grown production authentication. Use vetted JWT/OIDC library, issuer/audience/signature/time validation and controlled tenancy assignment. SAML/SCIM via approved identity integration later. |
| ADR-008 Evidence | PostgreSQL scoped evidence references and permitted minimized synthetic samples, integrity metadata and separately privileged append-only audit | Native record remains at source by default; protected external checkpoint/retention storage later where justified. Hashes do not confer immutability or regulatory records compliance. |
| ADR-009 External intelligence | Curated licensed catalog/source manifests separate from confidential tenant evidence, immutable approved versions | P1 offline import/review; scheduled fetcher later after SSRF, sanitization, egress and legal/provenance controls. |
| ADR-010 AI | Deterministic core with optional future provider interface and no default external inference | A disabled/unavailable model cannot prevent core assessments. Agent execution uses policy-gated typed tools, not unrestricted raw queries or access. |
| ADR-011 Connector execution | Trusted reviewed fixture adapter initially, separate least-privilege worker; live adapter sandbox and tenant-bound credentials as P2 gates | No dynamic untrusted plugin loading, arbitrary SQL/shell/network, or live customer credentials in P1. |
| ADR-012 Deployment | Self-hosted first, hybrid optional later, shared SaaS only after independent isolation and operating-control validation | Avoid tying software to a single cloud, proprietary SIEM, AI provider, or paid services; do not equate hosting provider assurance with CDOS assurance. |

These are proposed choices, not installed or tested components. Dependency licenses and maintenance/security status must be approved before locking; preserve Apache-2.0 for original application code and notices for permitted dependencies and standards. P0.7 defines verification tasks and acceptance gates; before functional product coding resolve exact approved versions, artifact hashes, base image digests, lockfile and compatibility/SBOM procedure in a controlled preflight. No resolved locks or test evidence is claimed by the architecture.

## 4. Planned repository structure

```text
src/cdos/
  api/                  # versioned API surface and request binding
  identity/             # principal and membership interface
  policy/               # deterministic operation authorization
  catalog/              # source/profile/mapping versions
  inventory/            # scope, owners, source instances
  connectors/           # typed contract and local fixture adapter
  normalization/        # independent reviewed mappings, validation
  assessments/          # state and computation
  evidence/             # references and lifecycle
  jobs/                 # bounded durable execution and recovery
  audit/                # decision and operation records
  ai_assurance/         # AI inventory, evidence, framework mapping; no provider in P1
  reports/              # redacted export and presentation
  persistence/          # repositories, tenant context, DB sessions
web/                    # TypeScript UI after stable contract
schemas/                # CDOS schemas; upstream pin metadata and approved artifacts
catalog/                # public, reviewed source and profile manifests only
fixtures/               # synthetic positive and negative cases only
tests/                  # unit, integration, contract, adversarial tests
migrations/             # DB schema and isolation migrations
deploy/                # localhost evaluation packaging
docs/                   # architecture, threats, operational/runbook specs
```

Folders not yet created. Internal modules communicate through typed domain interfaces. API calls must not bypass policy through persistence access; connector handlers must not directly mutate source systems. No tenant logs, keys or client configuration in repository or sample data.

## 5. Contracts and first API slice

Use API path prefix /api/v1. JSON schemas distinguish external contracts, internal storage representation and native/OCSF event projections. IDs opaque, server-issued; every resource reference must be checked against authenticated tenant and membership, never trust a tenant header or body as authority. Timestamps timezone-aware UTC with original source/timezone/precision retained where permitted. Unknown enum states explicitly represented; reject malformed input, unknown dangerous fields, unbounded scopes; version contract and document compatibility.

| Contract | Required semantics |
| --- | --- |
| PrincipalContext | authenticated actor/service ID, verified tenant membership, roles/scopes, purpose, request/run ID, policy version; not accepted as raw client input |
| ProductProfile / TelemetryProfile | immutable reviewed release, vendor/product/version/condition, event family, native field meaning, official source URI, mapping and provenance |
| SourceInstance | tenant-scoped source ID, profile version, deployment context, owner or unassigned, authorized fixture/connector type and scope; no secret in metadata |
| ConnectorCapability | supported operation, source format, permission, limits, version, health and applicability |
| QueryRequest | typed operation (metadata/sample/aggregate), tenant and actor from policy context, permitted source, explicit UTC interval, allowed fields, bounded filter AST, row/byte/time/cost limits, policy decision ID; no arbitrary query string in P1 |
| QueryResult | outcome (complete/partial/denied/unavailable/invalid/cancelled/failed), counts and bounds, page/coverage semantics, warnings, source locators, timestamps and query reference; distinguish zero complete results from non-complete |
| EvidenceRecord | tenant, observation time, native source/reference/digest when authorized, query/scope/result state, schema/mapping version, data quality, limitation, classification, retention label, evidence ID |
| CoverageObservation | documentation/applicability/configuration/access/observed/adequacy/test states independently, denominator plus unknowns, field validity/completeness, freshness thresholds, evidence IDs, reason |
| Finding | evidence refs, affected scope, gap/risk rationale, owner, disposition, uncertainty; no unsupported detection or compliance pass |
| JobRun | tenant, requesting actor, immutable assessment parameters/version, deadline, idempotency key, attempt, lease, state/cancellation, audit/evidence refs, redacted error |
| AuditEvent | tenant, actor/service, action, resource, correlated request/run, policy decision/version, time, outcome, classification; no secret or unapproved payload |

Proposed endpoints: GET /health/live and /health/ready (no sensitive details); GET /api/v1/profiles; POST and GET /api/v1/sources; POST /api/v1/assessments with source, interval and allowed assessment type; GET /api/v1/assessments/{id}; POST /api/v1/assessments/{id}/cancel; GET /api/v1/assessments/{id}/findings; GET /api/v1/evidence/{id}; authorized report export. User initiates platform-local inventory changes and assessment jobs; **read-only means no mutation of external security systems**, not a prohibition on storing CDOS metadata. Status codes and result errors defined/tested before UI. Authorization applies even to list, search, count, health beyond public minimal status and export.

## 6. Data boundaries and isolation

- P1 default local single-organization deployment, with at least two synthetic tenants exercised to detect isolation failures. Tenant-scoped records use tenant_id with scoped composite keys/foreign keys; public approved catalog is separate and contains no private records. Prevent cross-tenant joins and object references. A future dedicated instance/database option is not implemented yet.
- Every API, job claim, retry, query, report, audit access and artifact retrieval derives a scoped principal on the server, checks policy and uses scoped repository interfaces. Worker revalidates tenant, current authorization, source, job lease and budget at execution; permission revocation fails closed.
- PostgreSQL RLS defense-in-depth on tenant tables, including writes. Force RLS where applicable; runtime roles are non-owner, non-superuser, no BYPASSRLS, no migration/DDL/TRUNCATE/REFERENCES or broad admin privilege. Use verified transaction-local identity context, reset pooled sessions, deny missing context. Separate migration/backup and audit verifier roles; test bypass paths, foreign keys, connection reuse, exports and privileged operations. RLS is not sufficient against compromised application roles.
- Runtime per-purpose credentials and secrets held out of repo, never in job payload, logs or response. Synthetic demo uses no vendor credentials, invokes no external telemetry endpoints. Local evaluation generated secrets and development identity cannot enable production mode; no default known credential. Customer secret manager/KMS adapter, mTLS and rotation are production gates.
- Data minimization: retain approved query metadata, scoped evidence and allowed redacted samples; no default copy of native raw logs. Keep original semantic roles, source time and native locators distinct from storage metadata. No external AI or telemetry/analytics by default. Build/update traffic separate from runtime scope. Approved public documentation import isolated from tenant data.
- Evidence lifecycle: classification, owner, authorized access, retention policy, hold and deletion/export interface. Do not delete held records. Audit lifecycle separated from mutable inventory; separate insert/access roles, deny app update/delete, consider protected checkpoint store and externally verified integrity before production. No claim of SEC-designated recordkeeping or WORM yet.

## 7. Execution safety and assessment semantics

Define a deterministic policy decision interface: principal, versioned policy, operation, object/source, time range, requested field scope, purpose, budget, optional approval reference. Explicit deny by default and reason, policy version, correlation. Enforce at API, worker start, every connector call, evidence access and export. Policy failure/absence of scope implies no execution. Approval for future writes must be specific, expiring, independently verified and rechecked at execution; no source write connector in P1.

Use PostgreSQL job leases and transactional status updates; queue payload IDs and bounded params only. Status transitions: queued -> running -> completed/partial/failed/cancelled; lease/timeout/retry bounded; stale workers cannot overwrite a superseding attempt. Idempotency scoped to tenant/operation; append separate attempts with parent ID. Concurrency by tenant/source, per-job deadline and attempt/row/byte limits, no implicit all-index/all-time query, no infinite retry. On timeout or missing pages, return partial or unavailable and preserve limitations, not zero. Production cost/health limits, backpressure and worker recovery require measured tests.

Fixture connector accepts only enumerated test fixtures (no user-supplied arbitrary file paths), known schema-safe formats, size and time bounds. No live network; deny external DNS/egress for workload to extent tested in local packaging. Future live worker performs capability-aware bounded query compilation from typed AST, tenant-local vault refs, explicit source allowlist, validated TLS, rate limits, redirect handling, SSRF protections, cancellation and query cost assessment. External docs/events untrusted, not instructions; no runtime code loading or executable parser templates. Production workers need separate tenant isolation and security validation; P1 process split alone is not sufficient.

## 8. P1 first vertical slice (synthetic only)

1. Load reviewed, versioned starter product and field profiles with permitted source refs (PAN-OS traffic, identity authentication and cloud audit fixture candidates). Pin OCSF 1.10.0 verified schema artifact. Use relevant event classes only after validation against that version; do not guess class field names.
2. Register synthetic source A and an authorized source for a second synthetic tenant. Define eligible source/event families, required semantic fields, expected cadence and owner.
3. Submit a bounded assessment against fixture records through typed connector. Record policy outcome, query reference, interval, source counts and result state.
4. Normalize and validate selected native records using pinned profile/mapping; retain native locators/hashes and unmapped/ambiguous fields with explicit caveats.
5. Compute coverage axes and field/time-health; compare expected vs observed vs required. Preserve unknown, not applicable, redacted, invalid, partial and access denied distinctions. A metric must show denominator, scope and time.
6. Publish evidence-backed findings and scoped report; show owner and recommended remediation. Rerun same fixture/mapping/input and compare deterministic findings; audit access and decisions.
7. Test a stale source, wrong semantic field, optional missing field, partial result, empty complete result, access denial, invalid timestamp, source mismatch, malformed/oversized input, mapping drift, failure/cancel/retry, and cross-tenant API/job/query/evidence/export. Demonstrate no external endpoint, paid service or AI.

P1 expands this slice to the full scope in PRD: catalog-first and sample-first onboarding for supported synthetic formats, local documentation version lifecycle and review, network/auth/cloud plus synthetic AI operation/agent event-family mappings, AI inventory/framework evidence and model-disabled control contracts, scoped detection requirement mapping, telemetry workspace and report. The synthetic adapter must not be advertised as verified live Splunk/PAN-OS support. Actual vendor adapters require separate credentials, approved lab and controlled tests; no client data in public repo. First live integration candidate is a read-only Splunk adapter against an authorized non-production synthetic index; PAN-OS is the initial profile/mapping candidate, not live proof.

## 9. Deployment boundaries and responsibilities

| Mode | Provider / operator | Boundary and responsibility |
| --- | --- | --- |
| P1 evaluation | Local developer/customer | Loopback-only demo, synthetic data, local database and worker; no public port or production auth, no mandatory external networking; tests for secret leaks and startup failure. |
| Customer-operated private/on-prem | Customer/operator | Customer hosts identity, data, keys, storage, network, backup, operations and risk decisions. CDOS release owner supports signed artifacts, secure defaults and documentation; shared/customer control matrix required. |
| Future managed hybrid | Service provider + customer | Provider operates defined control-plane endpoints, auth and allowed job metadata; customer-local worker initiates outbound authenticated connection; credentials/native payload remain local; customer approves exact egress/summary; signed jobs, expiry/replay resistance and scoped worker identity. Fail closed if provider or policy unavailable. |
| Future managed full SaaS | Service provider + customer | Separate production tenant boundary, key isolation, audit, resilience, customer offboarding, subprocessors, IAM and contractual obligations, independently assessed before applicable regulated service. |
| Restricted/offline | Customer | No mandatory home connection; offline catalog and signed update packages, local identity and inference if enabled, approved lifecycle. Air-gapped operation is proposed only and must be tested. |

Regulated operating roles: maintainer/release security, customer security administrator, identity operator, data/source owner, analyst, independent reviewer/approver, audit/records custodian, incident owner, assessor. Define assignment by operating model. Separate approval/review roles from agents and source admin. In SaaS, platform administrators cannot inherit tenant analyst access without scoped monitored break-glass process.

## 10. Assurance traceability

| Requirement | Architecture mapping | First test / later release gate |
| --- | --- | --- |
| REG-01 | identity, policy, scoped DB roles | Two-tenant object, job and export denies; later enterprise federation, lifecycle and privileges |
| REG-02 | scoped persistence, worker boundary, approved destinations | Offline fixture path, negative cross-tenant and egress tests; later dedicated worker/residency |
| REG-03 | secret references, TLS/key interfaces | No secret in public fixtures/logs; later verified rotation, TLS and applicable validated cryptographic module |
| REG-04 | audit service, role-separated append privileges | Correlated decisions and denies, audit mutation test, later protected integrity checkpoint and operating evidence |
| REG-05 | classification/record class, retention/hold/service interfaces | Model and lifecycle tests; later hold/export/original reconstruction/regulated retention and independent validation |
| REG-06 | non-model policy, connector tool allowlist | No model needed and no source mutation; later injection, egress, approval, model change and validation tests |
| REG-07 | immutable profile/mapping refs, query and evidence lineage | Reproducible quality findings, partial/unknown tests |
| REG-08 | locked dependencies, migrations, CI and signed artifacts plan | review/scan/license/test gates, SBOM; later release signing and independent security validation |
| REG-09 | bounded job, lease/cancel/retry, backup/restore | Synthetic worker failure and retry; later measured RTO/RPO, workload recovery and IR exercise |
| REG-10 | dependency/source registry, deployment responsibility | License/source inventory; later vendor/subprocessor due diligence, contracts and exit plan |
| REG-11 | control/evidence contract, versioned catalog | Separate evidence/assessment/status; later scoped controls/OSCAL exchange and independent assessment |
| REG-12 | purpose, logging redaction, classification/export | Fixture privacy, unauthorized export and sensitive log negative tests; later customer DPIA/incident obligations |

Framework-to-control mapping is never proof. NIST OSCAL target import/export only after model and license validation, with applicability/version; no automatic compliance declaration. External review and customer approvals remain required before regulated production.

## 10A. AI and agentic boundary

Use [AI governance baseline](AI-GOVERNANCE.md) for AI-001–AI-020 and AI-T01–AI-T15. AI is a customer telemetry/assurance domain and a future CDOS runtime. P1 stores synthetic AI inventory/evidence/framework mappings and enforces a model-disabled policy contract; it has no model SDK/provider/tool execution. Deterministic identity, authorization, tenant isolation, evidence and audit remain outside models. Provider/model/agent protocols are later replaceable adapters behind typed capabilities and separate G4/G5 gates.

## 11. P0.6 acceptance / next gates

- Review the architecture and ADRs with maintainer; approve scope, candidate stack, deployment and storage boundaries. No live customer telemetry or secrets.
- P0.7 planning draft: [engineering backlog](ENGINEERING-BACKLOG.md) and [validation plan](VALIDATION-PLAN.md) trace in-scope TEL/KNOW/DET/UI/OPS and REG requirements to tasks/tests. G0 exact artifact/source verification and maintainer approval remain outstanding; no functional code before G0. Test provisional resource limits and refine from actual fixture baseline.
- P0.8 planning draft: [threat model](THREAT-MODEL.md) and [security policies](SECURITY-POLICIES.md) establish boundaries, attack surface, risk register, planned mitigations, verification and staged production limits. All risk mitigations remain unverified pending implementation/testing.
- Follow [G0 readiness](G0-READINESS.md), then P0.9 implement repository scaffold and first end-to-end synthetic slice; deterministic reproducible demo and redacted evidence export. Run test suites and show actual behavior. P1 completion is distinct from P0.9 slice completion. No production readiness claim.

## 12. Authoritative technical references

- OCSF official release [1.10](https://github.com/ocsf/ocsf-schema/releases/tag/1.10), [schema browser](https://schema.ocsf.io/).
- [FastAPI](https://fastapi.tiangolo.com/features/), [Python version status](https://devguide.python.org/versions/), [Pydantic](https://docs.pydantic.dev/), [SQLAlchemy](https://docs.sqlalchemy.org/).
- [PostgreSQL 16 RLS](https://www.postgresql.org/docs/16/ddl-rowsecurity.html), [Docker Compose](https://docs.docker.com/compose/).
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html).
- [NIST OSCAL](https://pages.nist.gov/OSCAL/), [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final), [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework).

Review documentation versions, license and applicable security advisories before selecting dependencies. All architecture and test requirements are independently authored; no external application source or private research is included.
