# P0.7 — Engineering backlog and implementation sequence

**Version 0.3 | 2026-12-16 UTC | Active implementation baseline.** ENG-002 through ENG-005 have bounded tested evidence; ENG-005 covers protected reads and audit storage, not actual durable jobs or exports. ENG-029 has a model-disabled contract subset. No task is independently accepted and G1 remains incomplete. The [roadmap checkpoint](../ROADMAP.md) is the mutable package-status register. ENG-006 is next for scoped intake; follow the [CLI handoff](CLI-HANDOFF.md) for the session workflow.

Read [PRD](../PRD.md), [architecture/ADRs](ARCHITECTURE.md), [telemetry knowledge](TELEMETRY-KNOWLEDGE.md), [vendor registry](VENDOR-DOCUMENTATION-REGISTRY.md), [regulated enterprise requirements](REGULATED-ENTERPRISE-REQUIREMENTS.md), [validation plan](VALIDATION-PLAN.md), [threat model](THREAT-MODEL.md), and [security policies](SECURITY-POLICIES.md). These documents form the build baseline. Where scope conflicts, maintain requirements and raise a documented decision; do not silently remove work or weaken controls.

## 1. Scope and delivery gates

- **G0 pre-implementation:** review P0.5–P0.8 design and ownership, resolve exact schema/dependency pins and redistribution rights, identify test environment, approve bounded synthetic scope. No actual product code before G0 readiness; preparatory artifact verification may occur separately.
- **G1 foundation (P0.9):** create minimal repository scaffold, secure packaging, tenant persistence, local development identity/authorization, audit and job contracts; test boundary failures before expanding data access.
- **G2 first working vertical slice (P0.9):** one synthetic network traffic family, a reviewed profile and mapping, fixture connector, bounded assessment, evidence-backed result/report, replay and negative tests; demonstrate end-to-end without network or AI. No live sources. Not full P1.
- **G3 P1 completion:** full in-scope PRD requirements, at least four reviewed event families (network traffic, authentication, cloud audit and AI operation/agent activity), four candidate synthetic formats (JSON, CSV, syslog, key-value), UI, profile review lifecycle, selected ATT&CK requirements and evidence export, repeatable local release, all applicable tests.
- **G4 P2 live adapter gate (later):** separately approved non-production environment, legal access, credential isolation, endpoint controls, connector cost/timeout/authorization, safe failure tests and explicit support status. First candidate: Splunk read-only synthetic index; PAN-OS is a traffic-profile candidate, not a verified live connector.
- **G5 regulated production / managed service gate (later):** operating boundary, customer/provider responsibility, threat re-assessment, all applicable REG controls implemented/independently assessed as required, evidence of operating effectiveness, customer risk approval, contracts and applicable authorizations/attestations. Not a P1 milestone.

P1 is self-hosted, synthetic-only, local, read-only toward sources, API-first, and no required model. CDOS may create its own source inventory, assessment jobs, evidence and findings. Out of scope: live vendor access; arbitrary uploaded files/network targets/queries; centralized raw-log lake; full SaaS; autonomous response; model providers; billing; full enterprise identity integration; production attestations. Core identity, authorization, isolation, evidence and audit are **not** excluded.

## 2. Work packages

Stable task IDs must be reused in branches, pull requests, tests, commits and evidence manifests. Size S = bounded change with simple dependencies; M = cross-module contract; L = multi-stage implementation/testing (split into smaller reviewable work items). These are relative complexity indicators only, not time estimates. Roles are accountable responsibilities, not assigned individuals or hiring commitments. Maintainer assigns owners before work; independent reviewer cannot self-approve sensitive changes. The [roadmap checkpoint](../ROADMAP.md) defines current package statuses; this table defines scope, dependencies and acceptance IDs. A bounded tested-pass does not mean acceptance.

| ID | Gate | Task / deliverable | Depends on | Role | Size | Trace / acceptance IDs |
| --- | --- | --- | --- | --- | --- | --- |
| ENG-001 | G0 | Review ADR decisions, P1 scope, ownership, risk acceptance, dependency/source terms and artifact pin register; resolve open decisions or mark blocked | P0.5–P0.8 | Maintainer + architecture/security reviewer | M | V00, S08, S10 |
| ENG-002 | G1 | Original repo scaffold, typed domain/API package, tests, CI with read-only PR permissions, dependency lock/verified artifact and license checks, secrets/SAST/SCA scans, local build and Compose | ENG-001 | Release engineer | M | V15, S08, S02 |
| ENG-003 | G1 | Versioned storage migrations, tenant/resource keys and constraints, RLS defense-in-depth, separated runtime/migrator/audit roles, scoped repo and connection context | ENG-002 | Backend/security engineer | L | S01, S02, S04, S09 |
| ENG-004 | G1 | Development-only local principal provisioning, verified scoped membership, role permissions; stable API /api/v1 error contracts and deterministic deny-default policy; prevent dev identity/bypass in production mode | ENG-002, ENG-003 | Identity/security engineer | L | S01, S06, S12 |
| ENG-005 | G1 | Audit service for security decisions, job/action/export outcomes including denials; protected runtime insert privileges, redacted payloads, correlation and timestamps; fail closed on sensitive operation audit failure | ENG-003, ENG-004 | Security/backend engineer | M | S04, S12 |
| ENG-006 | G1 | Query/connector contracts, bounded filters, typed result state, versioned schema/inventory ID design and capability registry; no external connector implementation | ENG-004 | Connector engineer | M | V02, V04, S02, S06, S09 |
| ENG-007 | G1 | Durable job lease/attempt/fencing/cancel/idempotency/timeout model; worker rechecks policy and version, quotas and bounded errors | ENG-003, ENG-004, ENG-005, ENG-006 | Backend/worker engineer | L | V04, S01, S04, S09 |
| ENG-008 | G1 | Evidence and records contracts, scoped ref/hash/classification/hold label, authorized read, redaction and export guards; separate audit/data access | ENG-003, ENG-004, ENG-005, ENG-007 | Evidence/privacy engineer | M | V10, S04, S05, S07, S12 |
| ENG-009 | G1 | Synthetic tenant and identity harness with two tenants and independently authored fixture manifests, deterministic timestamps, expected output and no real data | ENG-002, ENG-003, ENG-004 | QA/security engineer | M | V15, S01, S02, S03, S12 |
| ENG-010 | G1 | Offline approved catalog manifest and immutable profile/mapping versions with native semantics, version/edition, permission and documented conditions; import metadata only where rights require | ENG-001, ENG-003, ENG-004, ENG-005 | Telemetry/catalog engineer | M | V01, V09, V12, S07, S10 |
| ENG-011 | G2 | Catalog-first source inventory, source identity/owner and eligibility; ambiguous/unassigned status, authorized scope and discovery | ENG-006, ENG-010 | Telemetry engineer | M | V02, V11, S01 |
| ENG-012 | G2 | Local fixture adapter: enumerated preapproved network sample, capability/metadata/sample/aggregate, bounded time/fields/rows/bytes and explicit completion/partial/denied state; no arbitrary file path or live network | ENG-006, ENG-007, ENG-009, ENG-011 | Connector engineer | M | V04, S02, S06, S09 |
| ENG-013 | G2 | Version-verified OCSF 1.10.0 network class mapping candidate; separately preserve native/source/storage roles, time semantics, conditional fields and unmapped/invalid values; validation with exact approved schema | ENG-001, ENG-010, ENG-012 | Schema engineer | L | V05, V06, V08, S07 |
| ENG-014 | G2 | Telemetry health and expected-versus-observed evaluator with documented/applicable/configured/accessible/observed/adequate/tested axes, counts/last-seen and controlled denominator; explicit unknowns | ENG-007, ENG-011, ENG-012, ENG-013 | Telemetry engineer | L | V04, V07, V08, S07, S11 |
| ENG-015 | G2 | Findings, deterministic report and redacted evidence export; owner/unassigned, scope/window, gap rationale, status, limitation, provenance; stable canonical replay test | ENG-008, ENG-014 | Evidence/report engineer | M | V10, V11, S04, S05, S07, S12 |
| ENG-016 | G2 | Local vertical-slice demonstration and adversarial integration suite (two tenants, missing evidence, partial, revoked authority, job failure, audit failure), document run results and gaps | ENG-009, ENG-015 | QA + security reviewer | L | V01, V02, V04–V08, V10–V11, V15 subset; S01–S12 applicable |
| ENG-017 | G3 | Expand profile/mapping catalog and fixtures to at least authentication and cloud audit event families; event-family-specific fields and source conditions; positive and negative examples | ENG-010, ENG-013, ENG-016 | Telemetry/schema engineer | L | V01, V05–V08 |
| ENG-018 | G3 | Sample-first onboarding of approved synthetic JSON, CSV, syslog and key-value fixtures; bounded format classification, confidence/unknown, manual confirmation; fail safely on ambiguous/malformed input | ENG-009, ENG-010, ENG-012, ENG-017 | Telemetry engineer | L | V03, V05, S02, S07, S09 |
| ENG-019 | G3 | Documentation lifecycle: source manifests and permitted versioned local snapshots, diff/review/approval workflow, immutable history, rollback, stale flag, mapping validation and impact notification; no unbounded crawler | ENG-010, ENG-013, ENG-017 | Catalog engineer | M | V09, V12, S07, S10 |
| ENG-020 | G3 | Import selected approved ATT&CK identifiers/versions and OCSF metadata under license; independent detection use-case requirements tied to event/semantic fields and applicability | ENG-001, ENG-010, ENG-017, ENG-019 | Detection/knowledge engineer | M | V12, V13, S10, S11 |
| ENG-021 | G3 | Complete time quality, completeness, stale/late/duplicate/conditional/null/redacted/unknown classifications across event families; source owner assignment/history | ENG-014, ENG-017, ENG-018 | Telemetry engineer | M | V04–V08, V11 |
| ENG-022 | G3 | Versioned detection-applicability assessment using required data and reviewed source scope; separate mapped/configured/tested and no claim of detection effectiveness from available fields | ENG-020, ENG-021 | Detection engineer | M | V13, S11 |
| ENG-023 | G3 | API-first React/TypeScript telemetry workspace: authorized source/profile list, scoped search/filter/pagination, field health, coverage matrix, evidence drill-down, owner, time/status, caveats | ENG-004, ENG-015, ENG-018, ENG-021, ENG-022 | Frontend engineer | L | V14, S01, S12 |
| ENG-024 | G3 | Retention/hold and export interface for synthetic evidence, record classes, deletion/hold conflict tests and restricted scope; explicit production limitations; not a regulatory recordkeeper | ENG-008, ENG-015 | Records/privacy engineer | M | S05, S12 |
| ENG-025 | G3 | Local operability: safe health/errors, resource metrics, capped retries/queries, backup/restore and teardown test, runbook, incident review simulation and no outbound runtime by default | ENG-007, ENG-016, ENG-024 | Operations/security engineer | L | V15, S02, S09, S12 |
| ENG-026 | G3 | Release/assurance evidence inventory: traceability matrix, risk review, dependency manifest/SBOM, artifact hashes and scan results, signed release/provenance path as applicable; verify clean offline local demo and documented limitations | ENG-002, ENG-016, ENG-019, ENG-023, ENG-024, ENG-025 | Release engineer + independent QA | L | V00–V15, S01–S12 applicable |
| ENG-027 | G4 | Design and independently validate first real read-only connector against explicitly authorized synthetic lab; source query AST compilation, vault ref, TLS, endpoint controls, cost/rate limits, paging, revocation; no real customer data | G3 approval, separate lab authorization | Connector/security engineer | L | V04, S01, S02, S03, S06, S09, S10; future tests |
| ENG-028 | G5 | Separate production/regulated readiness work packages after scope, risk/legal review, customer/provider responsibilities and applicable independent assessment; enterprise identity, key lifecycle, worker isolation, audit checkpoints, retention, resilience, approval, ongoing assurance | G3 and relevant P2/P3 gates | Maintainer + security/compliance owners | L | All applicable REG-01–REG-12, scoped acceptance plan; not P1 |
| ENG-029 | G1 | AI domain contracts: AI system/use case/provider/model/agent/tool/memory/evaluation records, tenant relationships, explicit unknowns, AI evidence minimization and model-disabled policy interface | ENG-003, ENG-004, ENG-008; AI baseline | AI governance + backend/security engineer | L | V16, V17, V19; A01–A04; AI-001/002/004/005/020 |
| ENG-030 | G2 | Synthetic AI inventory and agent-control fixture: no model/provider, no tool execution, deterministic deny decisions and evidence; connect one AI use case to owner/data/risk and framework mapping | ENG-009, ENG-010, ENG-029 | AI security/QA engineer | M | V16, V17, V19; A01–A06 |
| ENG-031 | G3 | Synthetic AI operation/agent event family profile and reviewed OCSF/native mapping, AI telemetry quality/coverage and evidence-backed gaps for identity/model/tool/memory/approval dimensions | ENG-013, ENG-014, ENG-017, ENG-029, ENG-030 | AI telemetry/schema engineer | L | V18; A02–A07; AI-003/004/006 |
| ENG-032 | G3 | AI assurance registry and workspace extension: pinned final/draft/community status, mappings, AI inventory/coverage views and explicit no-conformance status; run AI validation and update risk register | ENG-019, ENG-023, ENG-030, ENG-031 | AI governance/frontend/security reviewer | L | V17–V19; A01–A08; AI-001–006 |

## 2a. Synthetic extension packages (maintainer-authorized 2026-12-15)

The maintainer directed that CDOS cover the complete operating scope, including agentic workflows, skills, tools, investigation, compliance control evidence and coverage management. These packages bring the selected P2/P3 requirement IDs forward **only in their synthetic, read-only, model-disabled and non-executing form**. They keep their original requirement IDs and do not change the G4/G5 boundaries: no live sources, model/provider calls, tool execution, response actions or customer data. Each package needs its own acceptance plan (scope, tests, evidence) before it starts, and the gate rules in section 1 still apply. Design is independently authored from CDOS requirements.

| ID | Gate | Task / deliverable | Depends on | Requirement IDs | Acceptance (planned) |
| --- | --- | --- | --- | --- | --- |
| ENG-033 | G3-ext | Agent, skill and tool registry: versioned typed definitions (role, purpose, input/output schema, required data, tool scope, tenant context, budget, evidence requirements, risk tier), publish-time validation, immutable versions, and a deny-by-default capability check outside any model. Execution disabled. | ENG-004, ENG-006, ENG-029 | AGT-001, AI-005, AI-017 (contract portion) | Unknown/unscoped tool denied; self-approval rejected; version pinning; cross-tenant reference denied |
| ENG-034 | G3-ext | Approval and autonomy policy: per action class (read, enrich, notify, contain, remediate) and tenant, with an outcome of auto / require-approval / forbid; approval records bound to actor, action, tenant, target, arguments, expiry and evidence; separation of duties; no execution path. | ENG-004, ENG-005, ENG-033 | AGT-004, AI-018 (contract portion) | Approval reuse, expired, mismatched-args, self-approval and cross-tenant cases denied and audited |
| ENG-035 | G3-ext | Workflow and playbook definitions: typed versioned DAG of skills with explicit inputs, bounded fan-out, timeouts and human-approval steps; static validation before publish; deterministic dry-run plan over synthetic fixtures only. | ENG-007, ENG-033, ENG-034 | AGT-003 | Invalid graph, unsupported tool, missing approval step and unbounded loop rejected; dry-run reproducible |
| ENG-036 | G3-ext | Case and investigation model: alerts, cases, findings, verdicts (determination, confidence, rationale summary, evidence references, reviewer), timeline and a reusable investigation-question library mapped to required data, with explainable, evidence-backed records and no private reasoning capture. | ENG-008, ENG-015, ENG-033 | AGT-002 (synthetic portion), TEL-010 | Verdict without evidence rejected; evidence chain verifies; cross-tenant denied; deterministic replay |
| ENG-037 | G3-ext | Tenant context memory: human-created or human-approved organizational facts with provenance, scope, lifecycle (active/expiring/expired) and review; treated as untrusted content that cannot grant permission or change policy. | ENG-008, ENG-033 | AI-005, AI-013 (contract portion) | Expired fact excluded; injected instruction inert; unauthorized write denied |
| ENG-038 | G3-ext | ATT&CK coverage and detection assurance: technique coverage computed from detection applicability and telemetry health with separate mapped/configured/telemetry-adequate/tested states; export of coverage layers in an open, documented layer format; detection rule metadata (portable rule format, ATT&CK tags) without executing rules. | ENG-020, ENG-022 | DET-002, DET-003 (metadata portion) | No "covered" without telemetry and test evidence; unknown denominators explicit; layer export validates |
| ENG-039 | G3-ext | Compliance control framework mapping: versioned, rights-reviewed control catalogs (for example NIST CSF 2.0 and NIST SP 800-53 Rev. 5 identifiers; link-only where rights restrict text), mappings from CDOS evidence types to controls, evidence/unknown status per control, and an assessment export that never asserts certification or compliance. | ENG-008, ENG-010, ENG-019 | GRC-001, AI-002 | Unversioned or restricted import rejected; no compliance score; control status needs evidence |
| ENG-040 | G3-ext | Security context graph: typed relationships among assets, identities, sources, findings, owners, techniques and controls with tenant scope and provenance; bounded read queries only. | ENG-011, ENG-036 | KNOW-002, TEL-015 (synthetic portion) | Cross-tenant edge denied; provenance required; traversal bounded |
| ENG-041 | G3-ext | Threat intelligence records: approved synthetic indicator feed with provenance, confidence, expiry and decay; correlation produces "matched indicator" findings, never "confirmed compromise". | ENG-008, ENG-040 | INT-001 (synthetic portion) | Expired indicator ignored; unsourced indicator rejected; wording/status tests |
| ENG-042 | G3-ext | Management workspace and metrics: coverage by scope, source health trends, remediation ownership, and case metrics (time to conclusion, closure outcomes) computed only from recorded evidence. | ENG-023, ENG-036, ENG-038 | UI-002 | Metrics reproducible from evidence; unknowns shown; authorization identical to the API |

`G3-ext` means the package runs under the G3 synthetic authorization but is not part of the original P1 acceptance set; ENG-026 release assurance must list which extension packages are included.

## 3. Traceability matrix: in-scope P1 functional requirements

| PRD requirement | Engineering owner packages | Acceptance test |
| --- | --- | --- |
| TEL-001 Product/event catalog | ENG-010, ENG-017 | V01 |
| TEL-002 Source inventory/discovery | ENG-011, ENG-012 | V02 |
| TEL-003 Catalog/sample onboarding | ENG-011, ENG-018 | V03 |
| TEL-004 Telemetry health | ENG-012, ENG-014, ENG-021 | V04 |
| TEL-005 Field intelligence | ENG-013, ENG-017, ENG-021 | V05 |
| TEL-006 OCSF normalization | ENG-013, ENG-017 | V06 |
| TEL-007 Expected vs observed | ENG-014, ENG-021 | V07 |
| TEL-008 Time/data quality | ENG-013, ENG-014, ENG-021 | V08 |
| TEL-009 Documentation lifecycle | ENG-010, ENG-019 | V09 |
| TEL-010 Evidence and reports | ENG-008, ENG-015 | V10 |
| TEL-011 Source owner tracking | ENG-011, ENG-015, ENG-021 | V11 |
| KNOW-001 Standards ingestion | ENG-010, ENG-019, ENG-020 | V12 |
| DET-001 P1 detection applicability portion | ENG-020, ENG-022 | V13 |
| UI-001 Telemetry workspace | ENG-023 | V14 |
| OPS-001 Self-hosted demo | ENG-002, ENG-016, ENG-025, ENG-026 | V15 |
| AI-001 AI inventory/use cases | ENG-029, ENG-030, ENG-032 | V16, A01 |
| AI-002 AI framework registry/mapping | ENG-029, ENG-030, ENG-032 | V17, A08 |
| AI-003 AI operation telemetry | ENG-031, ENG-032 | V18, A02/A07 |
| AI-004 AI evidence minimization | ENG-008, ENG-029, ENG-031 | V18, A03 |
| AI-005 model-disabled agent controls | ENG-004, ENG-029, ENG-030 | V19, A04–A06 |
| AI-006 AI telemetry coverage | ENG-014, ENG-031, ENG-032 | V18, A07 |

No P2/P3 requirements are silently promoted or abandoned. Deferred requirements retain original IDs: AI-007–020, TEL-012–016, KNOW-002, DET-001 remaining applicability scope and DET-002–003, INT-001, AGT-001–004, GRC-001, UI-002, OPS-002–003. Each must receive a future acceptance plan before implementation.

## 4. Regulated design traceability

P1 checks architecture primitives and explicitly limited evaluation behavior only; not an independent assessment or complete regulatory control implementation. Production control owners, operation periods, exact obligations and assessor evidence are deployment-specific.

| REG requirement | P1 engineering packages | S-test group | Required later before applicable regulated use |
| --- | --- | --- | --- |
| REG-01 identity and boundaries | 003, 004, 007, 023 | S01 | Enterprise IdP/MFA lifecycle, privileged access/revocation and independent isolation review |
| REG-02 residency/isolation | 002, 003, 009, 012, 025 | S02 | Per-tenant dedicated worker/keys where required, actual regions, egress and subprocessors |
| REG-03 crypto/secrets | 002, 004, 009 | S03 | Vetted TLS/encryption/key store/rotation, applicable exact validated crypto module |
| REG-04 trustworthy audit | 003, 005, 008, 015 | S04 | Independently protected integrity checkpoints and operating evidence |
| REG-05 records governance | 008, 015, 024 | S05 | Scoped records retention, legal hold, regulatory reproduction/WORM or qualifying mechanism where applicable |
| REG-06 governed AI | 004, 006, 012, 016 | S06 | Model threat tests, policy-independent tool control, approval/revoke, opt-in endpoints; no model in P1 |
| REG-07 telemetry evidence | 010, 013, 014, 015, 019 | S07 | Verified live provenance and authorized source-bound evidence |
| REG-08 secure SDLC | 001, 002, 026 | S08 | Release signing/provenance verification, risk-based patching, independent penetration test |
| REG-09 resilience | 007, 012, 025 | S09 | Measured scoped RTO/RPO, restore/isolation and incident exercises |
| REG-10 supplier oversight | 001, 010, 019, 026 | S10 | Vendor review, data usage/regions, agreements/exit, applicable subprocessor monitoring |
| REG-11 continuous assurance | 014, 020, 022, 026 | S11 | Scoped control catalogs/assessment and independent evidence/POA&M |
| REG-12 privacy & operations | 004, 005, 008, 015, 023, 024, 025 | S12 | Approved privacy impact, customer reporting clocks, records and support procedures |

Package numbers in this table use ENG- prefix. Prioritize security tasks before dependent features. All S-test groups have planned subcases in the [validation plan](VALIDATION-PLAN.md) and link to threat IDs in [threat model](THREAT-MODEL.md).

## 5. Version and dependency verification work (G0)

The architecture records candidate technology choices: Python 3.13, FastAPI, Pydantic v2, PostgreSQL 16, SQLAlchemy 2/Alembic, pytest, OCI/Compose, React/TypeScript and OCSF 1.10.0 (tag 1.10). The [dependency baseline](DEPENDENCY-BASELINE.md) records the exact scaffold lockfiles, package versions and hashes, verified image identities, and OCSF artifact metadata; hosted PostgreSQL integration has been executed. Targeted OCSF class validation, later dependency choices, local Compose, remaining SDLC controls and deployment-specific artifact checks remain outstanding. Do not invent values. Before coding, record approval of each dependency/release and support/security status, official provenance URL, license and redistribution/notice obligations, exact version, artifact digest, source date, verifier, validation and alternatives. Resolve transitive packages in a controlled build/test environment; capture lockfile, SBOM and base image identity before proceeding from scaffold to functional code. Verify OCSF artifact against official release and validate supported classes; if licensing or compatibility blocks, raise ADR change rather than silently pinning an arbitrary replacement. Lock installation and runtime network policy separately; no dependency downloads at runtime.

Approved candidate documentation anchors: [OCSF release](https://github.com/ocsf/ocsf-schema/releases/tag/1.10), [Python support](https://devguide.python.org/versions/), [FastAPI](https://fastapi.tiangolo.com/), [Pydantic](https://docs.pydantic.dev/), [PostgreSQL support](https://www.postgresql.org/support/versioning/), [SQLAlchemy](https://docs.sqlalchemy.org/), [Docker Compose](https://docs.docker.com/compose/), [ATT&CK](https://attack.mitre.org/resources/attack-data-and-tools/). Use local approved artifacts after acquisition and source-rights review. No proprietary or restricted material in public artifacts.

## 6. Work intake, review and definition of done

For each task, create a work item with ID, requirement(s), acceptance test IDs, dependencies, authorized scope/tenant, threat/policy references, accountable owner, reviewer, expected artifact, change impact, status and blocking decisions. Status: planned / ready / in progress / blocked / review / tested-pass / tested-fail / accepted. Acceptance is not automatic from a merged PR. A test failing or unrun is never treated as passed. Mark not applicable only with scope rationale, reviewer and version. Update roadmap and record new risks.

Definition of ready: prerequisite gates satisfied, explicit scope and data contract, threat/policy implications reviewed, dependency/source provenance approved, test fixtures and expected outcomes defined, no live source/customer secret. Definition of done: independent CDOS code and synthetic tests, expected and actual conditions, pinned artifact and commit provenance, versioned docs and migration behavior, security scans/review, traceability manifest, no unresolved blocking findings, reviewer acceptance. Do not claim compliance from a demo. Any risk exception requires an owner, scope, compensating controls, expiry/reevaluation and maintainer plus security reviewer approval; nonwaivable release blockers are listed in [security policies](SECURITY-POLICIES.md).

Next action: follow the [current roadmap](../ROADMAP.md), [G0 readiness](G0-READINESS.md) and [CLI handoff](CLI-HANDOFF.md). Review ENG-006 intake against the verified ENG-004/005 boundaries and obtain scoped approval. Continue pending preflight and AI framework metadata as dependencies require. No new implementation scope or gate approval is authorized by the backlog alone.
