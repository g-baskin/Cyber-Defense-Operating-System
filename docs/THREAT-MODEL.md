# P0.8 — CDOS threat model and risk register

**Version 0.1 | 2026-12-15 | Design-stage, unverified.** This threat model covers the proposed P1 local synthetic evaluation, the logical architecture and identified future deployment differences. No penetration tests, controls or residual risk have been verified. Do not re-use P1 scope as production assurance.

Baseline: [architecture](ARCHITECTURE.md), [AI governance and agent security baseline](AI-GOVERNANCE.md), [PRD](../PRD.md), [regulated enterprise requirements](REGULATED-ENTERPRISE-REQUIREMENTS.md), [engineering backlog](ENGINEERING-BACKLOG.md), [validation plan](VALIDATION-PLAN.md), [security policies](SECURITY-POLICIES.md).

## 1. Scope, goals and assumptions

Security objectives: preserve tenant confidentiality and privacy, enforce least-privilege authorization, keep evidence verifiable and appropriately scoped, protect availability and reproducibility, ensure source systems remain unmodified, and constrain any future model or tool to accountable policy. Protect both customer and platform assets. Detect and disclose uncertain or incomplete findings. Treat maliciously crafted telemetry, catalog documents, UI display content, external responses, future model outputs and software dependencies as potentially untrusted.

P1 is localhost synthetic-only. No live vendor access, real secrets/customer records, external network, third-party model, managed control plane, public endpoint, production identity or autonomous source mutation. Local host/operator/runtime configuration administrator is trusted in evaluation; a compromised host or runtime superuser is outside verified protection. Two logical synthetic tenants and separated application/DB roles test isolation primitives, not full adversarial SaaS multi-tenancy. Runtime networks are restricted; dependency acquisition occurs separately in controlled build phase. P1 does not imply disconnected production operation, FIPS module validation, WORM preservation, SOC 2 attestation, FINRA approval or a federal authorization.

Potential threat actors: unauthorized network peer; malicious or compromised tenant user; overprivileged/compromised application/service identity; malicious contributor/build dependency; malicious/incorrect source or documentation publisher; insider with access to evidence/audit; future compromised connector, hosted provider, model or hybrid worker. Include accidental misconfiguration, clock drift, source outage and human mistake. No specific external customer, competitor or attack target.

## 2. Assets and security criticality

| Asset | Why protect it / owner role | Classification in evaluation |
| --- | --- | --- |
| Tenant identity, membership and policy context | Authorization root; identity/security owner | Synthetic confidential; no real credentials |
| Source inventory, connector capability and scope | Prevent unauthorized query and misattribution; data/source owner | Tenant-scoped simulated confidential |
| Job metadata, deadlines, claims and approvals | Execution bounds, replay prevention, attribution; worker/policy owner | Tenant-scoped simulated confidential |
| Native event locators, mapping and evidence | Integrity, scope, reproducibility and retention; evidence custodian | Synthetic scoped evidence |
| Coverage and detection applicability findings | Decision accuracy, false assurance prevention; telemetry/detection owner | Tenant-scoped synthetic |
| Audit/security/operation records | Attribution, evidence review, access accountability; audit custodian | Synthetic security-sensitive |
| Approved public profile/schema/standard manifests | Correct/authorized semantics and provenance; catalog owner | Public only after rights/review |
| Service credentials, keys, signing/build identity | Prevent misuse and tampering; platform/release owner | Secret, exclude from repository/data fixtures |
| Runtime, migration/backup roles and release packages | Isolation, integrity, recovery; platform/release owner | Security-sensitive |
| Later regulated records/raw telemetry, prompts/embeddings/model I/O | Customer data, restrictions and legal holds; customer owner | Prohibited in P1; future policy-specific classification |

## 3. Trust boundaries and data flows

```mermaid
flowchart TD
  U[Local operator / future enterprise IdP] -->|TB-01 request / principal| A[API]
  A -->|TB-02 policy and scoped storage| P[Deterministic authorization]
  P --> D[(PostgreSQL: tenant metadata / evidence / jobs / audit)]
  P -->|TB-03 authorize and enqueue| J[Job service]
  J --> D
  D -->|TB-03 claim and revalidate| W[Worker]
  W -->|TB-04 bounded fixture operation| F[Local approved fixtures]
  F -->|TB-05 untrusted data| N[Parser / normalization]
  C[Public source snapshots / catalog manifests] -->|TB-05 quarantine / review| N
  N --> Q[Coverage and findings]
  Q -->|TB-06 scoped evidence / audit| D
  D -->|TB-06 policy checked| R[Redacted report/export]
  R --> A
  B[Reviewed build inputs / manifest] -->|TB-07 signed verified release path| A
  B --> W
  X[Future agent / external connector / hybrid] -. TB-08 later independently gated .-> P
```

Logical flow; not proof of process/network enforcement. Future IdP and connectors are not enabled in P1. Public catalog schema is distinct from tenant-scoped data. Protected signing/checkpoint service is a future production gate, not present today.

| Boundary | Crossing | Must enforce and record | P1 owner role |
| --- | --- | --- | --- |
| TB-01 | Local operator/client to API, future external identity provider | Server-verified principal, tenant membership/timing, role/scope; deny arbitrary tenant claims and production mode | Identity owner |
| TB-02 | API/policy to tenant persistence | Tenant-scoped resource/parent keys, deterministic checks, transaction context, constrained DB roles and RLS; deny missing context, verify write too | Backend/security owner |
| TB-03 | API/job queue to worker | Immutable versioned parameters, current identity/policy/tenant/source, bounded lease/attempt/recheck, idempotency, deadline and fencing | Worker owner |
| TB-04 | Worker to fixture connector | Enumerated fixture IDs, typed bounded scope, no arbitrary path/query, read-only, no external egress | Connector owner |
| TB-05 | Source/document/fixture into parser/mapping/catalog | Safe bounded parse, schema validation, immutable approved profile version, source provenance, no executable content; separate public and tenant data | Catalog/schema owner |
| TB-06 | Evidence/audit/report to store, reviewer or recipient | Tenant/resource/classification/purpose, redaction, audit integrity/access roles, scoped retention/hold and export | Evidence/records owner |
| TB-07 | Code/dependency/build pipeline to runtime | Authorized source/changes, version/digest, licenses, review, artifact verification and least privilege | Release/security owner |
| TB-08 | Future IdP, connector, hybrid channel, AI tool/model endpoint and service provider | Independent risk review, mTLS/vault/egress, scoped model, human approval, signed expiring jobs, customer authorization and supplier controls | Future platform/security/customer owners |

Entry/exit inventory: minimal liveness/readiness endpoints (no sensitive diagnostics), versioned authenticated resource APIs, local fixture manifest, approved public catalog acquisition/build channel, job claims, database role/network, report download, setup/migration/backup/restore, dependency and release artifacts. Future external endpoints must be separately inventoried and approved. No unapproved public endpoint, callback or remote documentation fetch during P1 runtime.

## 4. Threat classification and prioritization

STRIDE tags: S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege. Use qualitative **inherent design risk** before proposed mitigations; no fabricated quantitative likelihood or vulnerability score. Critical (C): unauthorized access, secret/evidence tampering, bypass or source escape that undermines isolation or baseline trust; High (H): major reliability, data integrity/availability, unsafe assurance or privacy harm; Medium (M): scoped degradation or operational gap with bounded consequence. Future threats have priority relative to future scope. Reviewer revises likelihood/impact based on deployment and actual test evidence; residual status is unassessed until verification. All threats listed below = planned/unverified, no tests run, residual=unassessed. Owner roles must be assigned by maintainer. Critical/high in-scope risk must be mitigated and verified before P1 release; no exceptions for nonwaivable blockers in security policy.

## 5. Risk register — P1 evaluation

| ID | Boundary / STRIDE | Inherent | Scenario and effect | Planned mitigation | Verification / requirements | Owner |
| --- | --- | --- | --- | --- | --- | --- |
| TM-01 | TB-01 S/E | C | Unverified identity, tenant assertion or role grants access to another scope; dev auth accidentally active in production | Verified server-derived principal and membership; constrained local identity; fail closed in production/dev mode; scoped role checks | S01a/e; REG-01, REG-12 | Identity/security |
| TM-02 | TB-01/02 I/E | C | Object, property, list/search/count or export omits tenant or resource policy; disclosure or unauthorized changes | Enforce selected resource and parent ownership at service and persistence, never client authority, test every API operation and UI link | S01b, S12d; REG-01/02/12 | API/security |
| TM-03 | TB-02 I/T/E | C | Missing or stale tenant transaction context, overprivileged role, pooled connection or migration/restore bypasses isolation | Scoped composite PK/FK; RLS defense-in-depth forced as applicable, non-owner/no BYPASSRLS runtime, separate roles, default deny, reset context, restricted migration/restore | S01c, S02c, S09c; REG-01/02/09 | DB/security |
| TM-04 | TB-03 T/E/R | C | Stale/duplicated/revoked job runs on wrong source or stale result overwrites evidence | Tenant/actor-bound immutable job, current membership/policy/source/budget recheck, leased/fenced attempts, cancellation/idempotency and correlated audit | S01d, S06d, S09b; REG-01/04/09 | Worker/policy |
| TM-05 | TB-04/05 T/E/D | H | Unsafe fixture selection, malicious or oversized/malformed input reaches unintended file or exhausts parser | Enumerate fixture IDs; no arbitrary paths/uploads/network; bounded safe parsers with explicit formats, size/structure limits; inert text and controlled errors | S02a, S06c, S09a, V03; REG-02/06/07/08/09 | Connector/schema |
| TM-06 | TB-05 T | H | Malicious/stale catalog or incorrect schema mapping poisons telemetry semantics, leading to false findings | Allowlisted curated source, rights/version/digest, review and approve immutable mapping versions, test schema and drift, rollback; no auto promotion | S07b/c, S10a, V09; REG-07/08/10/11 | Catalog/schema |
| TM-07 | TB-01/03/06 I | C | Service credential or restricted value leaks in fixture, job, report, error, support/CI log or public repo | Unique scoped secrets, exclude payloads, redact and minimize, secret scans and unauthorized scope tests; no live credentials | S03a/b/c, S12a/c; REG-02/03/12 | Platform/privacy |
| TM-08 | TB-04/07/08 I/E | C | Unapproved runtime network, external model, live source or telemetry leak leaves local environment | Network default deny except local approved service connections; no external connectors/models; separately controlled build/retrieval; verify runtime traffic/binding | S02a/b/d, S06a, S10b; REG-02/03/06/10 | Platform/security |
| TM-09 | TB-02/06 T/R | C | Audit entry altered, omitted or misattributed; sensitive access succeeds when audit unavailable | Separate privileges and append-only runtime access, mandatory correlated decision/outcome, fail closed sensitive action, controlled monitoring and later independent protected checkpoints | S04a/b/c/d; REG-04/12 | Audit/security |
| TM-10 | TB-05/06 T/R | C | Evidence attached to wrong tenant/source/version or altered; fabricated provenance/unsupported integrity claims | Scoped immutable references, mapping/profile/version/query/time/result limitations, verified digest only when available, lineage and replay review; protect storage access | S01b, S07a/d, V10; REG-04/07/11 | Evidence/schema |
| TM-11 | TB-01/03/04 D | H | Excess requests, repeated jobs or unbounded queries exhaust resources and distort results | Validated caps, per-tenant/global queue/concurrency, timeout, throttling and partial state, bounded retries and recovery | S09a/b, V04; REG-09 | Worker/ops |
| TM-12 | TB-05/06 T/R | H | Missing/partial/denied telemetry represented as confirmed absence or compliance/detection effectiveness | Independent states/known denominator and limitations, deterministic test oracle; separate mappings, observed evidence, test result, formal assessment | S07c/d, S11a/b, V07/V13; REG-07/11 | Telemetry/detection |
| TM-13 | TB-01/06 I/T | H | Export includes disallowed fields/scope or display treats untrusted text as active behavior | Purpose/tenant/role redaction, safe serialization/rendering, disable active content/formulas in export; deny unauthorized link/download | S01b, S12a/b/d, V14; REG-05/12 | UI/evidence |
| TM-14 | TB-06 T/I | H | Premature deletion under hold, over-retention, unapproved reconstruction claim or export | Classify evidence and record class separately, approved retention/hold precedence, authorized deletion and lifecycle audit, original locators distinct from copy; synthetic only | S05a/b/c/d; REG-05/12 | Records/privacy |
| TM-15 | TB-07 T/E | C | Unreviewed dependency/artifact, compromised build or secret leak via untrusted PR leads to insecure distribution | Exact verified pins and license/provenance, immutable reviewed code, least privilege CI, SBOM/scans, review and signing path, no production access in CI | S08a/b/c/d, S10a; REG-08/10 | Release/security |
| TM-16 | TB-02/03/06 D/R | H | Job/database/storage outage or backup/restore failure causes data loss/incorrect replays | Explicit partial/failed outcomes, scoped backup/restore test, bounded retry/lease, known limitation, recovery runbook and incident exercise; no promised RTO/RPO yet | S09b/c/d; REG-04/09 | Operations |
| TM-17 | TB-01/02/06 I/E | H | Public health/status/diagnostic output or support logs disclose security-sensitive operational context | Minimal health endpoint, role-gated details, redacted correlated error, no untrusted diagnostics or raw logs | S01b, S03b, S12b/c; REG-01/12 | API/operations |
| TM-18 | TB-05/06 T/R | H | Clock/timezone error, incorrect cadence or source-delay classification corrupts chronology and gap severity | UTC/timezone/precision preservation, separate time origins, fixed test reference and declared cadence; if unknown, report unknown and reconcile | S04d, S07c, V08; REG-04/07 | Telemetry/evidence |
| TM-19 | TB-02/05/06 T/E | H | Unreviewed owner/profile/risk exception change modifies expected scope or status without accountability | Role-based approval, immutable approved versions/history, audit privilege changes and decision evidence, expire exceptions, retain unresolved status | S01b, S04a, S11b, V11; REG-01/04/11 | Catalog/risk owner |
| TM-20 | TB-01/03/06 E/I | H | Evaluation mistakenly exposed publicly or promoted as production, using known default identity or untested operation | Local loopback, generated dev credentials, explicit evaluation label, production startup refusal, secure configuration/test; no production claims | S01e, S02b, S03c, V15; REG-01/02/03/08 | Platform/security |

## 6. Future threats — not enabled or verified in P1

| ID | Boundary / STRIDE | Inherent | Future scenario | Required independent mitigation and test before enablement | Requirement / owner |
| --- | --- | --- | --- | --- | --- |
| TM-21 | TB-08 S/I/E | C | Live adapter contacts unauthorized endpoint, accepts unsafe provider response, credential leaks or query exceeds permission/cost | Dedicated customer-approved lab, typed query compilation, least privilege connector-specific scope, vault refs, endpoint allowlist/DNS/redirect/SSRF defenses and TLS, bounded paging/time/size/cost, revocation test, no live production data in public | REG-01/02/03/07/09/10; connector+customer |
| TM-22 | TB-08 T/E/I | C | Malicious telemetry/document/model output attempts to subvert policy, gain tools or disclose data | Treat content untrusted; strict tool contracts, deterministic authorization on every request independently of model, no arbitrary shell/network, isolated context, provider opt-in/allowlist/retention, injection/leakage/replay and fallback tests | REG-02/06/12; AI security+privacy |
| TM-23 | TB-08 S/T/E | C | Unapproved or reused approval, model approving itself, stale permission leads to disruptive source write | Separate human role, exact tenant/actor/target/arguments/action/expiry binding, recheck and consume authorization, independent deny, effect/rollback verification, revocation and replay tests before writes | REG-01/04/06/09; workflow+source owner |
| TM-24 | TB-08 S/I/T/E | C | Impersonated hybrid worker/controller, stale job or cross-tenant routing leaks secrets/evidence | Customer-local credentials and execution, mutually authenticated scoped channel, signed time-limited job, replay and policy checks, output minimization, customer-approved egress and offboarding, independent review | REG-01/02/03/04/06/10; platform+customer |
| TM-25 | TB-06/07/08 T/I/R/D | C | Real regulated records handled outside preservation, boundary or contractual obligations; provider certificates misrepresented | Scoped records and customer-provider responsibility, actual data lifecycle/incident/region and subprocessor reviews; applicable validated crypto configuration, operational restore and independent authorization/attestation only if relevant; evidence/exit | REG-03/04/05/08/09/10/11/12; records/compliance/customer |
| TM-26 | TB-01/02/08 I/E/D | C | Shared SaaS or privileged support layer mixes tenant compute/storage/model context, outage or unsafe admin access | Separate tenant isolation architecture and independently tested scope/cache/queues/storage/worker/restore/identity; purpose-bound support access and break-glass, provider operational controls, risk review and customer approval | REG-01/02/03/04/09/10/12; platform/customer/security |

These future risks remain open and disabled with no residual rating. Reassess the trust boundaries, actual cloud/service/data scope, provider responsibilities, legal basis, controls and environment before live integrations, AI, hybrid or any regulated production. Future availability and vendor-specific assertions are not accepted on the basis of P1 tests. No exploit instructions, external target testing, or permission to attack third-party infrastructure.

### AI and agentic threat extension

[AI-GOVERNANCE.md](AI-GOVERNANCE.md) defines AI-T01–AI-T15 covering shadow AI, model/provider drift, prompt/goal hijack, tool and non-human identity abuse, memory poisoning, inference leakage, unsafe output consumption, hallucination/overreliance, denial/cost cascade, agent supply chain, evaluation manipulation, human trust exploitation, inter-agent trust, privacy attacks and decommission residue. P1 validates only inventory/evidence schemas and model-disabled controls through V16–V19 and A01–A08. Actual model/provider/agent risks remain open and disabled until G4/G5-specific testing. AI framework mapping is not mitigation evidence.

#### AI risk register: P1 synthetic status (ENG-029 to ENG-032)

Status describes tested behavior for the synthetic, model-disabled P1 boundary only. "Open" means the risk remains for any enabled model, provider or tool; no critical or high risk is waived or accepted here, and independent review is pending for every row.

| ID | Inherent | P1 control tested | Status | Owner role | Evidence |
| --- | --- | --- | --- | --- | --- |
| AI-T01 shadow/unowned AI | H | Unknown/shadow inventory states, owner-less use case reported as missing links, unreconciled agents and models listed in coverage, unknown denominators | Open; synthetic tests pass | AI governance owner | [ENG-030/031](evidence/ENG-030-031-AI-FIXTURE-TELEMETRY.md), [ENG-032](evidence/ENG-032-AI-ASSURANCE-API.md); V16, V18, A01, A07 |
| AI-T03 prompt/goal hijack | C | Content cannot change policy: deterministic deny decisions outside any model; prompt/response content rejected before normalization | Open; synthetic tests pass | AI security engineer | V19 (`evidence/manifests/V19-eng032-pass.json`), A03, A05 |
| AI-T04 tool/identity abuse | C | Per-agent tool scope and approved version, delegation/self-approval/expired/consumed approval denied, decisions persisted through protected audit with a storage-enforced chain | Open; synthetic tests pass | AI security engineer | V19, A04, A06; `tests/integration/test_ai_control_decisions_db.py` |
| AI-T05 memory/retrieval poisoning | H | Agent memory writes always denied, cross-tenant store denied, memory facts human-approved only (ENG-037) | Open; synthetic tests pass | AI security engineer | V19, A05 |
| AI-T06 sensitive inference leakage | C | Key-name guard rejects prompt/response/message/reasoning/secret content without retention; values under allowed keys are not scanned (residual) | Open; partial | Privacy engineer | A03 (`evidence/manifests/A03-eng031-pass.json`) |
| AI-T08 hallucination/overreliance | H | Framework views state `conformance: not_assessed`; candidate mappings decide nothing unless explicitly allowed; coverage is observation only | Open; synthetic tests pass | AI governance owner | V17, A08; `tests/test_ai_assurance_api.py` |

AI-T02, AI-T07 and AI-T09 to AI-T15 have no P1 control beyond disabled execution and remain open and untested.

## 7. Risk review process and residual evidence

1. Maintainer assigns accountable owners and independent reviewer for each workstream; map each threat to task(s), S/V test IDs, operating boundary and REG requirement. All current risk outcomes are untested.
2. At every G1–G3 gate, record implementation/version, expected and actual evidence, control design and effectiveness, changed scope and residual qualitative risk; unresolved high/critical in-scope blocks acceptance. Design intent, mapping and documentation are not mitigation verification.
3. If a new boundary, component, live vendor adapter, model, data classification, auth/role, storage/record class, deployment region, dependency, source format, query capability or operation changes, reopen affected threats and rerun tests before enabling changes.
4. Exceptions only for eligible non-blocking scoped risk under approved policy: ID, threat and requirement, named accountable owner and independent reviewer, rationale, compensating control/evidence, bounded duration/expiry, reevaluation and revocation. Critical/high in-scope P1 release blockers cannot be excepted. Never imply acceptance of an undeployed future boundary.
5. Keep actual confidential test evidence/customer incidents in authorized private storage; public repository contains synthetic fixtures, redacted test artifacts, and design-level risk register. Coordinated vulnerability reporting and safe authorized lab testing only.
6. Before production: updated environment-specific DFD and threat analysis; real implementation evidence, independent review, operational tests and remediation, security architecture/privacy/compliance/customer signoff, and any applicable government/third-party assurance requirements. No design-stage regulatory approval.

## 8. Authoritative references used

- [Microsoft threat modeling and STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats) (threat categories, not a prescribed CDOS score).
- [OWASP API Security Top 10 2023](https://api-security.owasp.org/), [OWASP ASVS 5.0.0](https://asvs.owasp.org/) (application/API test design).
- [PostgreSQL 16 row security documentation](https://www.postgresql.org/docs/16/ddl-rowsecurity.html) (RLS limits/privileged roles; not a guarantee of isolation).
- [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final), [NIST incident response SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html).
- See [regulated source register](REGULATED-ENTERPRISE-REQUIREMENTS.md) for applicable financial, government and assurance profiles. No blanket regulatory claim, no copied tests or restricted standards text.
