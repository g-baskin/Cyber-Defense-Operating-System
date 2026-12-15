# Cyber Defense Operating System — Product Requirements Document

**Milestone:** P0.5 | **Version:** 0.2 | **Date:** 2026-12-15 | **Status:** Maintainer review draft; requirements, not implemented functionality.

## 1. Mission and product

CDOS is an independently developed vendor-neutral cyber defense operating layer that knows what security products are present, understands what telemetry they can produce, verifies what is accessible and adequate, and turns that evidence into prioritized defensive improvements. It operates across existing SIEMs, security tools, cloud services, data lakes and authorized APIs without mandatory migration. Specialized agents use evidence and policy-controlled tools to investigate, hunt and coordinate defense.

Core questions: What can we actually observe? What defensive use cases can we validate? Where are the gaps, why do they matter, who owns them, and what will close them?

The first product is the **Telemetry Intelligence Engine**. It understands documented capability, customer configuration, observed telemetry, required telemetry and tested detection as distinct states. An installed product or active connector is not proof of adequate event coverage.

## 2. Users and jobs

| Persona | Job to be done |
| --- | --- |
| Telemetry/SIEM engineer | Discover sources, understand schema/timestamps, onboard and validate fields, measure collection quality and cost. |
| SOC analyst/threat hunter | Find queryable data relevant to a case; retrieve evidence and distinguish uncertainty from confirmed activity. |
| Detection engineer | Map specific use cases to required events/fields, verify applicability and validate detections. |
| Security architect | Discover products, assets, owners and data paths; prioritize gaps by service/asset risk. |
| GRC/auditor | Map scoped observations and verified evidence to applicable controls; understand limitations. |
| CISO/MSSP | Identify gaps across authorized environments, track remediation and measure outcomes. |
| Platform operator/contributor | Maintain connector and catalog releases, permissions, availability, and independent code provenance. |

## 3. Product domains

CDOS covers CAASM, SIEM interoperability, SOAR, TIP, CTEM, GRC, UEBA, AI inventory/telemetry/assurance, governed agentic defense, and the enterprise knowledge graph as independently enabled modules. See the README capability model. Shared services: tenant/identity/policy, connector SDK, source catalog, canonical evidence, query planner, versioned mappings, knowledge graph, workflows, audit, and reporting. Do not imply that CDOS replaces all existing systems or offers all modules in the first release.

## 4. Telemetry intelligence requirements

Maintain a documented vendor baseline (product, release, feature/license, event family, available transport, field semantics, timestamp semantics and documentation provenance), tenant baseline (installed product/version, eligible assets, owner, enabled logging, permissions, retention, source IDs), observed evidence (accessible data, fields, scope, freshness and quality) and risk-based telemetry requirements (applicable assets, use cases, control profile and policy). Keep native payload and collection metadata separate from OCSF projection; support CIM/ECS/ASIM and vendor-native inputs through reviewed versioned mappings. OCSF is a canonical schema, not a query language.

Read [Telemetry Knowledge Specification](docs/TELEMETRY-KNOWLEDGE.md) and [Vendor Documentation Registry](docs/VENDOR-DOCUMENTATION-REGISTRY.md).

### Core proposed contracts (independent names and interfaces; no database design yet)

- ProductProfile: vendor/product, version/build/edition, deployment/management mode, capabilities, lifecycle, entitlement conditions, source references.
- TelemetryProfile: event family, native format/version, semantic attributes, types/units/timestamps, expected/conditional fields, configuration prerequisites, retention and redaction.
- SourceInstance: tenant, product/version, environment, source identity, owner, authorized connection and expected cadence.
- ConnectorCapability: query/discovery operations, limits, permissions, schema/transport, support status.
- EvidenceRecord: tenant, native reference, source, query/time/scope, observation timestamp, completeness, schema and mapping versions, provenance, limitations; raw record remains inside authorized boundary unless explicitly approved.
- CoverageObservation: applicability, expected scope, declared/configured/accessible/observed/adequate/tested states, denominator, evidence, confidence, status and reason.
- DocumentationSource: canonical URL, version/locale, published date if available, retrieved time, permitted usage, digest, review state and history.
- DetectionRequirement: use case/technique and required event families/semantic fields, applicability and validation evidence.
- Finding/RemediationTask: evidence refs, gap impact, priority rationale, owner, action, review/closure status.

### AI, agentic and model-risk requirements

AI is both a protected customer technology domain and a future CDOS execution capability. CDOS must inventory AI systems/use cases/providers/models/agents/tools/memory, assess AI-specific telemetry and controls, map versioned AI frameworks, and govern its own agents through deterministic external policy. Read [AI Governance, Agent Security and AI Telemetry Baseline](docs/AI-GOVERNANCE.md). The deterministic telemetry product operates without a model. P1 adds AI schemas, synthetic evidence and model-disabled policies; no provider/model is called.

## 5. Functional requirements

Priority P1 = initial telemetry-first release; P2 = subsequent platform extension; P3 = later advanced capabilities. All are planned, not implemented.

| ID | Phase | Requirement | Acceptance condition |
| --- | --- | --- | --- |
| TEL-001 | P1 | Product/event catalog | Each profile has official source, version/edition, semantic definition, verification and conditional requirements. |
| TEL-002 | P1 | Source inventory/discovery | Import declared inventory and discover authorized reference sources; ambiguous identity is unresolved, not silently merged. |
| TEL-003 | P1 | Sample-first and catalog-first onboarding | Identify probable vendor/format/family in synthetic JSON, CSV, syslog, key-value; report confidence, support manual override/unknown. |
| TEL-004 | P1 | Telemetry health | Capture observed count, event family, last seen, query bounds, completeness and source health; lack of access != lack of data. |
| TEL-005 | P1 | Field intelligence | Show native path/type/meaning, origin, mapping target, version, observed completeness and conditionality; no guessing based on field name. |
| TEL-006 | P1 | Normalization | Pin official OCSF schema release; validate class/attribute mapping; retain native reference, unmapped attributes and conversion caveats. |
| TEL-007 | P1 | Expected vs observed | Separate documented, applicable, configured, accessible, observed, adequate, tested; missing/partial/unavailable/unknown not conflated. |
| TEL-008 | P1 | Time and data quality | Distinguish event, receive, ingest, query time and timezone; flag stale, late, duplicate, invalid and dropped data when measurable. |
| TEL-009 | P1 | Documentation lifecycle | Versioned source checks, change detection, review tasks and fixtures; no silent promotion or invented fields. |
| TEL-010 | P1 | Evidence and reports | Reproducible observations with tenant, time/scope, query ref, count, limitations and safely redacted evidence export. |
| TEL-011 | P1 | Data owner tracking | Bind source to team/service/owner; unassigned state and tasks supported. |
| TEL-012 | P2 | Federated queries | Capability-aware bounded native query compilation, minimum fields, pagination/checkpoints, cost/time caps, partial status. |
| TEL-013 | P2 | Connector SDK | Contract for versioning, discovery, auth, capabilities, health, validation and synthetic integration tests. |
| TEL-014 | P2 | Pipeline/cost analysis | Evidence-backed parsing loss, unnecessary copies, field and format drift, duplicate events, volume/latency; no reduction recommendation without use-case review. |
| TEL-015 | P2 | Asset coverage | Inventory/eligible population vs observed assets with explicit unknown denominator and criticality. |
| TEL-016 | P2 | Onboarding guidance | Draft parsing/configuration/test recommendations; human review, never automatically deploy. |
| KNOW-001 | P1 | Standards ingestion | Version official OCSF and selected ATT&CK content, identifiers and attribution; source licensing tracked. |
| KNOW-002 | P2 | Context graph | Typed relationships among assets, identities, source, threats, findings, owners and controls with scoped provenance. |
| DET-001 | P1/P2 | Detection applicability | Map specific use-case semantic requirements to available data, not generic log type counts. |
| DET-002 | P2 | Detection assurance | Distinguish mapped, configured, enabled, telemetry adequate, tested positive/negative and outcome verification. |
| DET-003 | P3 | Detection engineering | Candidate independently authored portable/native rules with fixtures, rollback plans and review. |
| INT-001 | P2 | Threat intelligence | Approved feeds with provenance and expiry; contextual correlation does not equal confirmed compromise. |
| AI-001 | P1 | AI system/use-case inventory | Versioned synthetic inventory captures owner, purpose, lifecycle, risk/applicability, data classes, provider/model/agent/tool/memory relationships and explicit unknowns. |
| AI-002 | P1 | AI framework registry | Exact framework release/status/license and reviewed mappings; no automatic compliance score or restricted standard redistribution. |
| AI-003 | P1 | AI operation telemetry | Versioned synthetic agent/model/tool/policy/approval/retrieval activity evidence with classification, scope, timing, result and provenance. |
| AI-004 | P1 | AI evidence minimization | Preserve versions and evidence without requiring private chain-of-thought, secrets or unrestricted raw prompts/outputs. |
| AI-005 | P1 | Model-disabled agent control | Deterministic deny-default tool/target/argument/budget/approval contract tested without executing a model or external tool. |
| AI-006 | P1 | AI telemetry coverage | Expected/configured/accessible/observed/adequate/tested states for AI identities, providers/models, tools, memory, approvals and telemetry. |
| AI-007 | P2 | Model/provider due diligence | Data use/training/retention, regions/subprocessors, service identity, versions/change behavior, security, availability and exit evidence. |
| AI-008 | P2 | Risk-tiered evaluation | Use-case-specific validity, security, privacy, reliability, robustness, human oversight and safe-failure thresholds bound to an immutable release. |
| AI-009 | P2 | Adversarial AI evaluation | Safe synthetic injection/goal/tool/identity/memory/data leakage/supply-chain/cost and denial tests with limitations. |
| AI-010 | P2 | Retrieval/memory governance | Current access, tenant, provenance, classification, freshness, poisoning review, correction/deletion/hold and index/embedding version. |
| AI-011 | P2 | AI monitoring and change control | Detect model/provider/instruction/tool/policy/data/retrieval/evaluation drift; material changes reopen risk and tests. |
| AI-012 | P2 | Human oversight | Consequence-appropriate trained review, action context/evidence/limitations, reject/stop/revoke/escalate and non-deceptive approval. |
| AI-013 | P2 | AI incident response | Scope, preserve minimized evidence, disable/revoke, provider/customer escalation and applicable reporting without universal clocks. |
| AI-014 | P2 | Authorized AI discovery | Customer-approved AI asset/telemetry discovery with explicit unknown/shadow state; no unapproved endpoint scanning. |
| AI-015 | P3 | Governed model invocation | Approved local/provider endpoint, opt-in destination/data handling, immutable evaluation release, fallback and audit. |
| AI-016 | P3 | Governed agent execution | Short-lived identity, per-tool current policy, bounded delegation, human approval and effect verification; no self-approval. |
| AI-017 | P3 | Multi-agent interoperability | Authenticated peers, versioned capability schemas, signed/scoped messages, provenance and loop/cascade/delegation limits; no transitive trust. |
| AI-018 | P3 | Consequential actions | Exact actor/tenant/target/action/args/expiry authorization and approval, execution recheck, effect verification and recovery. |
| AI-019 | P2+ | AI decommission/replacement | Revoke identities/tools/keys/routes, handle memory/cache/records/export/deletion and revalidate dependent workflows. |
| AI-020 | All | Model/provider neutrality | Core assessment works without AI; provider/model failure cannot bypass security or evidence requirements. |
| AGT-001 | P2 | Agent and skill registry | Versioned role, model/tool scope, tenant context, budget, allowed actions, evidence requirements. |
| AGT-002 | P3 | Investigation / threat hunting | Bounded read-only plans and tools with evidence-backed results, caveats and audit; human escalation. |
| AGT-003 | P3 | Workflow builder | Typed versioned workflows and skills validate before publish; immutable run version; fail closed for unsupported tools. |
| AGT-004 | P3 | Authorized response | Independent permission, approval bound to actor/action/tenant/args/expiry, verify effect, record failure; no auto-response in P1. |
| GRC-001 | P2 | Control assessment | Import applicable authorized profiles, map evidence/unknowns; do not claim compliance certification. |
| UI-001 | P1 | Telemetry workspace | Source list, product profile, expected/observed matrix, field health, evidence, owner, status and time filters. |
| UI-002 | P2 | Management workspace | Coverage by scope, risk, source health and trends, remediation ownership and evidence references. |
| OPS-001 | P1 | Self-hosted demo | Reproducible local installation and synthetic data; no mandatory paid LLM or vendor subscription for demo. |
| OPS-002 | P2 | Hybrid workers | Outbound customer-side worker, tenant-scoped identity, local secrets, bounded job and policy egress. |
| OPS-003 | P3 | Managed service | Tenant isolation, quota, audit, customer lifecycle, deletion/export, support and independent security verification before production. |

## 6. Key workflows

**Catalog-first:** Declare environment scope and source permissions -> match product/version/configuration to official profile -> inspect authorized source metadata and bounded samples -> normalize and validate semantics -> compare expected/observed/required and report evidence/owner -> re-evaluate after remediation.

**Sample-first:** Accept sanitized sample -> infer probable format/product with uncertainty -> confirm profile -> assess source fields, timestamp, parsing and OCSF mapping -> produce draft onboarding recommendation and tests -> human-controlled deployment elsewhere.

**Documentation drift:** Monitor approved documentation and release channels -> hash/compare permitted metadata and schema changes -> review affected event fields/versions/prerequisites -> test new profile independently -> approve/publish immutable version -> notify relevant configured instances and preserve previous mappings.

**Detection assessment:** Define use case/technique and applicable assets -> resolve minimum event families/semantic attributes -> validate actual collection and access scope -> test detection behavior against synthetic or explicitly authorized evidence -> separate coverage gap, test result, missing evidence; assign remediation.

**Investigation (later):** Provide case/evidence requirements -> agent plans bounded permitted queries -> policy evaluates each call independently -> record source evidence and limitations -> synthesize observations and hypotheses -> human approval for consequential actions.

## 7. Security and nonfunctional requirements

- Explicit authenticated tenant/actor/role/scope for every query, retrieval, workflow and tool call; fail closed. Test cross-tenant database, graph, queue, cache, connector, export and retrieval access.
- Least privilege read-only credentials, tenant-local vaults or scoped secret stores; no secrets/raw logs in prompts, source code, docs or audit payload unless authorized and sanitized. External model use opt-in governed by egress policy.
- Treat external vendor docs and telemetry as untrusted content. Allowlisted origins, URL/SSRF defenses, safe parsers, resource limits, prompt-injection separation and content sanitization; no executing document instructions.
- Preserve source provenance, time ranges, query scopes, versions and evidence status. Auditable ordered records and independently protected integrity checkpoints where appropriate; no claim hash chains alone prevent tampering.
- Query budgets (time/rows/bytes/cost/parallelism), filters, cancellation, retries with backoff and idempotent checkpoints. No default all-time/all-index scans; monitor intentional sampling, source API delay and pagination.
- Data retention and deletion per tenant, encrypted in transit/at rest, access control, export and policy-controlled data residency. No raw telemetry upload by default.
- Signed/integrity-verified packages where appropriate, dependency SBOM, license/attribution review, vulnerability and test review; protect build and release artifacts.
- Independently author specifications, implementation and tests. No copy/port of other applications or private client source/configurations. Public standards and approved third-party dependencies may be integrated only following usage review.
- Document availability, degradation and error states. Performance/availability SLAs require measured baseline; no unsupported guarantees.

## 8. Deployment recommendation — self-hosted and SaaS-compatible

**Proposed decision:** split control plane from tenant data plane logically from day one. Deliver self-hosted first, then managed hybrid; optional full SaaS later. Do not build billing or production SaaS before proving telemetry value. Design tenant boundaries even for a single tenant installation.

| Mode | Control plane | Data plane | Sequence |
| --- | --- | --- | --- |
| Community/self-hosted | Customer/local | Customer/local | P1 first; demo synthetic and no paid model dependency |
| Managed hybrid | Managed CDOS | Outbound customer-local worker | P2/P3; customer credentials/raw records remain local by default; only authorized minimized results leave |
| Full customer-hosted / private cloud | Customer-selected environment | Same | Later regulated use; deployment and isolation verified separately |
| Native SaaS | Hosted tenant services | Approved managed APIs/ingestion/storage | Optional; explicit retention/egress consent, cost and security validation |
| Isolated/offline | Local | Local | Future; signed catalog snapshots, local models, no network-dependent connectors |

Control plane: public knowledge catalog, deployment configuration, policy/identity, workflows, UI, aggregate evidence as allowed. Tenant data plane: credentials, native query execution, source-local data access and normalization, confidential evidence storage. Customer can choose location of evidence and model processing. Shared vendor knowledge contains no customer configuration or telemetry. Managed control plane threat model, worker authentication, signed artifacts, revocation, offline operation, deletion/export and tenant isolation must precede live customer use. P0.6 makes specific architecture/stack decisions (API/runtime, data stores, UI, orchestration, queue, identity, secrets, model adapters, packaging). No commercial pricing or hosting commitment approved yet.

## 9. Initial release scope and acceptance criteria

P1 read-only telemetry intelligence: synthetic reference environment, product/source catalog, sample identification and native field validation, OCSF mapping, expected vs observed event-family/field health, source ownership and evidence-backed coverage report. Prioritize network traffic, authentication, cloud audit and synthetic AI operation/agent activity examples; Splunk adapter and PAN-OS traffic fixture are proposed first real integration candidates after reference connector. Exact first OCSF release and source adapter order pinned during P0.6.

- At least one reproducible synthetic environment and reference adapter; demo does not need credentials, external paid API or model.
- At least four documented event families (network traffic, authentication, cloud audit and synthetic AI operation/agent activity) with reviewed profiles, mapping provenance and positive/negative fixtures; distinguish documented targets from tested connectors.
- Fixtures include redacted null, incorrect timestamp, unmapped event, partial query, throttling, access denied, stale telemetry and genuinely empty query. No false complete/safe states.
- Every finding presents source evidence reference, scope, observed/expected states, time range, limitations and owner or unassigned; repeat assessment with same input gives consistent result.
- Test bounded queries, no external mutation, tenant isolation failures denied, credential redaction and safe doc ingestion; AI model/tool execution remains disabled while AI inventory, telemetry, framework mapping and policy contracts are tested.
- No requirement to migrate stored data; integration-specific supported operations published.
- MVP explicitly excludes full SIEM storage, autonomous response, universally translated queries, all product coverage, every technique/control, paid SaaS onboarding and any compliance certification.
- Numeric performance/cost targets established from measured P0.6/P1 baselines, not marketing promises.

## 10. Metrics and dependencies

Track percent of applicable source/asset scope with observed and sufficient telemetry separately; event-family and semantic-field adequacy; last-seen/lag; parsing success; complete/partial query rate; unassigned and unresolved gaps; validated use cases vs mapped detections; time to identify/close gaps; evidence reproducibility; documentation age/drift; operator effort and measured query costs. Count unknowns explicitly; define denominator and time window. Optimize costs only after checking coverage and retention obligations.

Open decisions: tech stack, runtime, schema versions, product profile formats, evidence/graph storage, first adapter priorities, identity and secrets, documentation terms, licensing/provenance, source retention, public contributor governance, commercial model and SLA. Vendor access may be gated/paid/version-specific; lack of docs or entitlement does not imply lack of capability. Avoid formal compliance conclusions; validation depends on scope. See [ROADMAP.md](ROADMAP.md) for progression and [P0.6 proposed architecture and ADRs](docs/ARCHITECTURE.md) for the current design baseline (review pending). The [P0.7 engineering backlog](docs/ENGINEERING-BACKLOG.md) and [validation plan](docs/VALIDATION-PLAN.md) trace all in-scope P1 and REG requirements to tasks and acceptance tests; [P0.8 threat model](docs/THREAT-MODEL.md) and [security policies](docs/SECURITY-POLICIES.md) define security gates and risk assumptions. No implementations or test results claimed.

## 11. Authoritative standards

OCSF https://ocsf.io/ and https://github.com/ocsf/ocsf-schema; OpenTelemetry https://opentelemetry.io/docs/; ATT&CK https://attack.mitre.org/resources/attack-data-and-tools/; NIST CSF https://www.nist.gov/cyberframework; OSCAL https://pages.nist.gov/OSCAL/; CISA KEV https://www.cisa.gov/known-exploited-vulnerabilities-catalog. Other standards remain in README; use official versions and approved terms. Vendor documentation links belong in the independent registry. This is a planned product, not a certified or live service.

## 12. Regulated enterprise and government assurance

[Regulated Enterprise and Government Assurance Requirements](docs/REGULATED-ENTERPRISE-REQUIREMENTS.md) is a mandatory cross-cutting design baseline (REG-01–REG-12). Target banking, securities and public-sector deployment needs from the first architecture decision. Separate customer/self-managed, provider-managed and government authorization boundaries. Include assurance in the CDO capability model: versioned scoped controls, deterministic enforcement, evidence lifecycle, assessments and remediation. No blanket compliance or vendor approval claim; applicable requirements are determined by deployment/data/entity/contract and independent assessment.

P0.6 must trace these requirements to system boundaries, architecture decisions and control responsibilities; P0.7/P0.8 must deliver acceptance tests and adversarial threat models. P1 remains synthetic/read-only with no regulated customer workload. Before regulated production, require applicable controls, security testing, operating evidence, customer risk approval and any necessary independent attestation or authorization. Do not assume a cloud provider's assurance automatically applies to CDOS. See the assurance baseline for official source references and test gates.
