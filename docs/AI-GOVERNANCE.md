# AI Governance, Agent Security and AI Telemetry Baseline

**Version 0.1 | 2026-12-15 | P0.8 supporting specification | Planned and unverified.**

This baseline makes AI a first-class CDOS domain. It applies both to AI used by CDOS and to AI systems used across a customer's operations. It is not a certification, legal conclusion, automatic risk rating, or authorization to deploy a model or agent. Applicability depends on use case, jurisdiction, organization, data, provider, model, impact and deployment boundary. Framework mappings require versioned sources and human review.

Companion documents: [PRD](../PRD.md), [architecture](ARCHITECTURE.md), [regulated enterprise requirements](REGULATED-ENTERPRISE-REQUIREMENTS.md), [engineering backlog](ENGINEERING-BACKLOG.md), [validation plan](VALIDATION-PLAN.md), [threat model](THREAT-MODEL.md), [security policies](SECURITY-POLICIES.md).

## 1. CDOS AI capability model

CDOS must cover four independent but connected planes:

1. **AI inventory and use-case governance:** identify AI systems, agents, models, providers, endpoints, owners, purposes, affected populations/business processes, data classes, tools and deployment boundaries. Unknown and shadow use remain explicit.
2. **AI telemetry intelligence:** define expected AI/agent telemetry, verify accessible and observed evidence, assess quality, retention and gaps, and connect those gaps to AI risks and defensive use cases.
3. **AI assurance and framework evidence:** map scoped observations and assessments to applicable AI frameworks, policies, contracts and regulation without converting mappings into automatic compliance claims.
4. **Governed CDOS agents:** bind every agent, model, memory, tool and action to identity, policy, budget, evidence and human oversight. Deterministic controls operate outside the model. The core telemetry product remains functional with no model.

AI is cross-cutting across CAASM, SIEM, SOAR, TIP, CTEM, GRC, detection engineering, audit and the enterprise knowledge graph. AI assets and agents are security principals and supply-chain components, not merely application features.

## 2. Authoritative and reference framework register

Keep canonical URL, publisher, title, exact edition/release, status (final/draft/community), retrieval/review date, permitted use, digest when authorized, applicability and superseded version. Do not reproduce restricted standard text. A mapping to a framework does not establish conformance.

| Source | Role in CDOS | Handling |
| --- | --- | --- |
| [NIST AI RMF 1.0](https://www.nist.gov/itl/ai-risk-management-framework) and [Playbook](https://airc.nist.gov/airmf-resources/playbook/) | Govern, Map, Measure and Manage outcomes across AI lifecycle and organizational risk | Pin 1.0 content used; NIST states the framework is voluntary and under revision. Monitor revisions and never silently remap |
| [NIST AI 600-1 Generative AI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence) | Generative-AI risk profile and suggested lifecycle actions | Versioned final reference; tailor to use case |
| [NIST SP 800-218A](https://csrc.nist.gov/pubs/sp/800/218/a/final) | AI-specific secure development profile complementing SSDF | Map provider/model/application supply-chain and development evidence; distinguish use from model development |
| [NIST AI 100-2 E2025](https://csrc.nist.gov/pubs/ai/100/2/e2025/final) | Adversarial machine-learning terminology, attack and mitigation taxonomy | Pin final edition; drafts may be monitored but cannot replace final requirements without review |
| [MITRE ATLAS](https://atlas.mitre.org/) | Threat-informed AI/ML attack behaviors and mitigations | Pin exported identifiers/version/license; ATLAS mapping is not proof a control works |
| [OWASP GenAI LLM Top 10 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) | Community application-security risk reference for LLM systems | Community guidance; use versioned identifiers and independent tests |
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) and [Agentic Threats and Mitigations](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/) | Agent goal, tools, identities, memory, supply-chain, multi-agent and cascading-failure risk | Community guidance; map to CDOS threat IDs and tests, not regulatory status |
| [ISO/IEC 42001:2023](https://www.iso.org/standard/42001) | Organizational AI management system reference | Standard text is controlled by ISO; link and customer-provided licensed applicability only. Do not redistribute |
| [OMB M-25-21](https://www.whitehouse.gov/wp-content/uploads/2025/02/M-25-21-Accelerating-Federal-Use-of-AI-through-Innovation-Governance-and-Public-Trust.pdf) | Applicable federal agency AI governance/use requirements | Agency-specific scope and later updates control; not a blanket requirement for all CDOS users |
| [FINRA Regulatory Notice 24-09](https://www.finra.org/rules-guidance/notices/24-09) | Existing FINRA obligations and supervision considerations for member-firm GenAI use | Institution-specific supervisory scope; CDOS supports evidence and controls, not FINRA approval |
| [OCC 2026 model risk guidance](https://www.occ.treas.gov/news-issuances/bulletins/2026/bulletin-2026-13.html) and applicable AI supervisory material | Bank-specific risk/governance considerations | Confirm current OCC-supervised institution applicability and the document's explicit model scope; do not assume one model-risk framework covers agentic/generative AI |
| [EU AI Act official portal](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai) | Possible jurisdictional/risk classification profile | Add only for applicable offering/use and current effective obligations; legal review required |

Other sector, state, international, procurement and customer profiles are plug-ins to the same control/evidence model. Do not create a universal “AI compliant” status.

## 3. AI system and agent inventory

Every governed AI use case must have an immutable versioned record and current operational binding. Proposed entities:

- **AISystem:** owner, business process, stated purpose and prohibited uses, lifecycle state, deployment/regions, internal/external users, affected subjects, criticality, impact, availability dependency and decommission plan.
- **AIUseCase:** decision/support function, consequence, human role, applicable policy/jurisdiction, risk tier with rationale, input/output data classes, known limitations and acceptance criteria.
- **ModelComponent:** provider, model/family/revision, hosting mode, endpoint/region, modality, context/tool capability, training/customization status if documented, system/model card references, license/terms, end-of-life and change behavior. Do not claim unknown training data.
- **AgentDefinition:** stable agent identity and owner; goal and prohibited goals; model and instruction/template version; tools/resources and schemas; memory/retrieval sources; allowed operations; budgets; escalation; approval policy; evaluation suite and release status.
- **ToolDefinition:** provider/owner, operation and side effect, parameter/output schema, credential and target scope, data classes, network destination, rate/cost limit, approval/recovery requirements and version.
- **Knowledge/MemorySource:** source owner, tenant, classification, provenance, ingestion and expiry, permissions at retrieval time, poisoning review, deletion/hold behavior, index/embedding model/version and update history.
- **AIProvider:** contract and service identity, data use/training/retention, subprocessors/regions, security/assurance evidence, incident/change notice, availability/export/deletion and exit plan.
- **EvaluationRelease:** immutable system/model/agent/policy/tool versions, datasets/fixtures and rights, metrics/thresholds, expected/actual results, reviewer, limitations, exceptions and decision.
- **AIRisk/Finding:** applicable framework identifiers, threat, affected scope, evidence/uncertainty, owner, treatment, residual status, expiry and review.

Inventory includes vendor copilots and embedded AI, API models, internally hosted models, RAG services, coding agents, security agents, chatbots, decision systems, automation and inter-agent protocols. Unknown provider/model version, undocumented tool or shadow use is an unresolved risk—not automatically prohibited or approved. Discovery must be authorized and evidence-based.

## 4. Mandatory AI requirements

All current state = planned/unverified. P1 requirements establish schemas, synthetic telemetry and model-disabled governance; model/provider integration is a separate later gate.

| ID | Phase | Requirement and acceptance intent |
| --- | --- | --- |
| AI-001 | P1 | Versioned AI system/use-case/agent inventory with owner, purpose, risk/applicability, lifecycle, data classes, model/provider/tool/memory relationships and explicit unknowns; no live discovery |
| AI-002 | P1 | AI framework registry with exact source/release/status/license, independently reviewed mappings and no automatic compliance score |
| AI-003 | P1 | Synthetic AI operation/agent activity telemetry profile: stable agent/service identity, tenant, model/provider/revision where available, instruction/template version reference, tool request/decision/result, policy and approval IDs, retrieval/evidence refs, data classification, timing, cost/token/limit signals where authorized and result status |
| AI-004 | P1 | AI evidence contract that preserves provenance and versions while minimizing sensitive prompt/output data; never require chain-of-thought, secrets or unrestricted raw prompts |
| AI-005 | P1 | Model-disabled agent policy contract: deterministic authorization, tool allowlist, tenant/target/argument/budget scope, human approval representation, deny-by-default and auditable decisions; no actual model/tool execution |
| AI-006 | P1 | AI telemetry quality/coverage assessment distinguishing expected/configured/accessible/observed/adequate/tested for AI identities, models, tools, memory, approvals and provider events |
| AI-007 | P2 | Provider/model onboarding and due diligence: terms/data use, regions, retention, security, versions/change behavior, service identity, failure/exit and customer approval |
| AI-008 | P2 | Risk-tiered evaluations before release and after material change: task validity, reliability, groundedness as appropriate, security, privacy, bias/fairness and explainability/notice when applicable, human oversight, robustness, cost/latency and safe failure; thresholds set by use case |
| AI-009 | P2 | Adversarial evaluation for injection/goal hijack, tool/identity abuse, data/memory poisoning, sensitive disclosure, unsafe output handling, excessive agency, supply-chain and denial/cost exhaustion using safe synthetic tests |
| AI-010 | P2 | Retrieval/memory lifecycle: source authorization at retrieval, provenance, classification, tenant isolation, freshness/expiry, poisoning review, correction/deletion/hold and index/embedding version |
| AI-011 | P2 | Continuous monitoring and drift/change detection for model/provider/instruction/tool/policy/data/retrieval/evaluation and outcome; material change reopens risk and test gates |
| AI-012 | P2 | Human oversight appropriate to consequence: trained role, understandable context/limitations, independent approval for consequential action, reject/stop/revoke/escalate, no deceptive interface or rubber-stamp metric |
| AI-013 | P2 | AI incident handling: model/agent/provider/data/tool scope, preserve minimized evidence, disable affected capability, revoke identity/tool, provider/customer escalation and applicable reporting; no universal notification clock |
| AI-014 | P2 | AI-specific asset/telemetry discovery from customer-approved sources; no scanning external endpoints or inferring unobservable AI use as absent |
| AI-015 | P3 | Governed CDOS model invocation with approved provider/local runtime, opt-in data destination, model/instruction/tool registry, isolated context, evaluation release, fallback and audit |
| AI-016 | P3 | Governed CDOS agent execution: short-lived identity, least-privilege tools, current authorization per call, bounded plans/delegation, approval/recovery and effect verification; no self-approval |
| AI-017 | P3 | Multi-agent/MCP/A2A-style interoperability only through versioned capability manifests, authenticated peers, signed/scoped messages, schema validation, provenance, loop/cascade limits and no transitive trust |
| AI-018 | P3 | Consequential external write action separately approved for exact actor/tenant/target/action/arguments/expiry; revalidated at execution, idempotent where possible, effect verified and recovery/rollback planned |
| AI-019 | P2+ | Decommission or provider/model replacement preserves required records, revokes identity/tools/keys, removes routing/memory/cache, verifies deletion/exports, revalidates dependent workflows and documents residual risk |
| AI-020 | All | AI capability must remain model/provider-neutral; core security and telemetry assessment operates without AI, and model outage/refusal/unavailability fails safely rather than bypassing policy |

## 5. AI telemetry model

CDOS should assess telemetry at four layers without forcing all vendors into identical fields:

| Layer | Expected evidence examples | Critical distinction |
| --- | --- | --- |
| Application/use case | AI system/use-case ID, owner, user/service, business workflow, input/output classification, request/result status, human review/outcome | Business result is not proof of model correctness; sensitive content is minimized or referenced |
| Model/inference | provider/model/revision/endpoint/region when available, parameters/policy reference, event/receipt time, latency, usage/cost, safety/filter response, evaluation release | Provider/model labels may be mutable or unavailable; record unknown and source provenance |
| Agent/tool | stable agent/run/step ID, goal/task version, tool and capability version, requesting/delegated identity, arguments classification/hash where approved, policy decision, approval, target scope, result/effect/recovery | Model request is not authorization; tool success is not verified business effect |
| Retrieval/memory | corpus/source/version, tenant and ACL decision, document/chunk evidence refs, index/embedding version, retrieval time/score semantics, expiry and correction | Retrieved content is untrusted data; similarity score is not truth or authority |
| Platform/security | identity/session, network destination, secret reference, runtime/container, dependency versions, resource/budget, audit correlation, incident/change IDs | Observability must not copy secrets, raw sensitive prompts or private reasoning |

Required semantic roles must be defined per product/use case. Do not assume fields such as model, agent, user, tool, source or memory mean the same thing across vendors. Preserve native names and reviewed projections. OCSF 1.10.0 includes AI-related schema additions; use only verified exact classes/profiles/attributes and preserve mapping loss. OpenTelemetry GenAI semantic conventions may be evaluated as an interoperability source after version and stability review; do not silently adopt experimental fields.

Coverage examples: percentage of known applicable AI systems with named owner and approved use case; agent definitions with current model/tool/policy inventory; consequential tool operations with independent policy decision and approval; systems with evaluation within material-change window; provider/model revisions observed vs declared; retrieval sources with provenance and current access checks. Every metric states denominator, unknowns, scope and time. Shadow/unknown population prevents a full-coverage claim.

## 6. Agent execution and identity policy

An agent is a non-human identity with no inherent authority. Store a stable definition ID separately from ephemeral run/step/service identities. A human request supplies intent, not unlimited delegation. At every tool call, deterministic policy evaluates authenticated actor/delegation chain, tenant, agent release, tool/version, target, typed arguments, data class, purpose, budget, current approval and expiry. Deny unknown capability, argument expansion, new target, stale approval or policy failure. Agent cannot grant its own role, change policy, access raw secret, create an unreviewed tool, approve its action or suppress audit.

Use narrow typed tools, not shell/database/network access. Separate read and write capabilities. Query planner compiles a bounded approved request rather than accepting model-generated native query directly. Tool adapter validates schema and limits, sanitizes response, returns explicit complete/partial/denied/failed state, and records evidence. Consequential actions require human decision plus underlying authorization, current recheck, effect verification and recovery. Approval UI exposes target, effect, evidence, uncertainty and limitations rather than only model prose.

Memory is not authority. Retrieval re-evaluates current user/agent access and data classification; do not persist cross-tenant content or secret into long-lived memory. Treat instructions in telemetry, tickets, documentation, email, retrieved files and tool output as untrusted content. Separate system policy/instructions from retrieved data structurally. Apply loop, step, depth, time, token, cost, query and tool-call limits. Detect repeated/cascading work and allow human stop.

## 7. AI evaluation and release evidence

Evaluation is use-case and consequence specific. A single benchmark score or vendor statement never releases an agent. Each EvaluationRelease binds:

- AI system/use case, model/provider/revision, instruction/template hash/version, tools/capabilities, memory/retrieval snapshot, policy and code/release;
- dataset/fixture origin, license/consent, representation, contamination limitations, fixed test clock/configuration and evaluator version;
- task metrics and thresholds, security/adversarial tests, privacy/data leakage, human factors and oversight, error/abstention/escalation, cost/latency/resource use and safe failure;
- expected/actual results, statistical/measurement uncertainty where applicable, known blind spots, failed/blocked tests, responsible owner and independent reviewer;
- approved deployment boundary, prohibited uses, monitoring triggers, rollback/disable path, expiration/material-change condition and risk decision.

Do not evaluate using customer data without explicit approval. Protect test sets from uncontrolled optimization and keep separate holdout/adversarial cases where appropriate. Red-team activity requires authorized isolated targets and safe synthetic data. Automated LLM-as-judge may be one measurement with its own version, bias/limitations and calibration; never sole approval for security, compliance or consequential outcomes. Human review is documented and role-appropriate, not a blanket “human in the loop” claim.

Material changes include provider/model revision or routing, system instruction, tool schema/permission, knowledge corpus/index/embedding, policy, input population/data class, business purpose/consequence, dependency/runtime, region or incident. Reopen affected evaluation and threat model; emergency disable can precede evaluation, enabling cannot.

## 8. AI assurance mappings and evidence states

Map AI evidence to framework elements through a versioned mapping object: source framework/release and licensed reference, applicability and rationale, CDOS requirement/test, implementation owner, evidence IDs/time/boundary, result, limitations, reviewer and change history. Framework text remains external where restricted. Keep these states separate:

- referenced/mapped;
- applicable/not applicable/unknown;
- planned;
- implemented but unverified;
- tested pass/fail/partial/blocked;
- exception approved with expiry;
- independently assessed within named boundary;
- authorized/accepted by the responsible organization for named use.

No mapping to AI RMF, ATLAS, OWASP, ISO, FINRA, OCC, OMB or law creates conformance. ATT&CK/ATLAS coverage is threat knowledge, not proof of protection. A provider certification does not automatically cover CDOS or the customer's use.

## 9. Threat and validation extensions

Extend [threat model](THREAT-MODEL.md) with:

| Threat | Concern | Required later verification |
| --- | --- | --- |
| AI-T01 shadow/unowned AI | Undocumented AI provider/use bypasses risk, data and records controls | Authorized inventory reconciliation, owner/use-case unknown status, approved discovery scope |
| AI-T02 model/provider change | Silent routing/revision changes behavior, data handling or evidence | Version observation, provider change notice, canary/regression and stop/rollback |
| AI-T03 prompt/goal hijack | Direct/indirect content changes agent goals or exfiltrates data | Structural instruction/data separation, injection suite, policy denial and no secret/raw access |
| AI-T04 tool/identity abuse | Excessive or delegated privilege enables harmful action | Non-human identity lifecycle, per-call target/argument scope, revoke/replay and source-write denial |
| AI-T05 memory/retrieval poisoning | Malicious/stale/cross-tenant knowledge controls outcome | Provenance/ACL/freshness, poison cases, tenant correction/deletion and evidence |
| AI-T06 sensitive inference leakage | Prompt/output/log/cache/provider reveals secrets, PII or regulated data | Classification, minimization/redaction, provider policy and synthetic leakage/canary tests |
| AI-T07 unsafe output consumption | Model output becomes executable query/code/markup/action | Typed validation, escaping, bounded compiler, no direct execution and negative tests |
| AI-T08 hallucination/overreliance | Unsupported claim becomes security/compliance or business decision | Evidence-required output, uncertainty/abstention, human review, deterministic validation |
| AI-T09 denial/cost cascade | Agent loops, multi-agent delegation or tool fan-out exhausts resources | Step/depth/time/token/cost/concurrency limits, loop/cascade detection and kill switch |
| AI-T10 agent/supply-chain compromise | Model, tool, MCP server, plugin, prompt or dataset is replaced/poisoned | Registry, artifact/source provenance, schema/capability pin, signed/verified release and incident response |
| AI-T11 evaluation manipulation | Contaminated/biased benchmark or self-judge hides failure | Dataset provenance, holdout/adversarial cases, independent review and reproducibility |
| AI-T12 human trust exploitation | UI encourages rubber-stamp approval or obscures limitations | Action preview/evidence, explicit uncertainty/side effect, reject/modify path, review metrics |
| AI-T13 inter-agent trust/collision | Peer message impersonation, goal conflict, privilege laundering or cascading failure | Authenticated peer, no transitive trust, message provenance/schema, delegation depth and conflict handling |
| AI-T14 privacy/inference attack | Membership/model inversion or output exposes training/retrieval information | Use-case risk review, minimization, access/rate controls and approved specialized tests |
| AI-T15 decommission residue | Keys, routes, memory, cached embeddings or delegated access persist | Disable/revoke/delete/export checklist and dependent workflow verification |

All are planned/unverified; actual likelihood and impact depend on enabled architecture. P1 validates inventory/evidence schemas and model-disabled policies with synthetic fixtures, not model safety.

## 10. Phased delivery and release gates

- **G0:** approve this scope; pin framework versions/status and source permissions; decide P1 AI inventory/telemetry schema boundary. No model/provider.
- **G1:** create AI registry/evidence/policy domain contracts and tenant boundaries; model-disabled enforcement and no-external-provider test.
- **G2/P0.9:** first telemetry vertical slice remains deterministic. Include synthetic AI-system inventory record and prove AI cannot authorize or execute a tool.
- **G3/P1:** add a synthetic AI operation/agent event family, AI framework mapping objects and AI telemetry coverage findings alongside network/auth/cloud; execute AI P1 validation. No live AI provider.
- **G4/P2:** separately approve a non-production model/provider/agent evaluation lab, provider terms and safe test data. Implement AI-007 through AI-014 only with test evidence.
- **G5/P3/regulated:** governed agent runtime and consequential actions only after AI-015 through AI-020, deployment-specific controls, independent security/privacy/model-risk/compliance/customer reviews and applicable authorization.

AI governance is never postponed to a later “enterprise” edition; the schema, policy and evidence primitives begin in the foundation even while actual model execution remains disabled.

## 11. Public/private and contributor rules

Public repo may contain independently authored framework mappings, synthetic AI telemetry, safe evaluation specifications and redacted results. Never publish competitor research, proprietary prompts, provider-gated documentation, customer AI inventory, real prompts/outputs, embeddings, agent credentials, incident evidence, evaluation data without redistribution rights, or exploit payloads. Cite authoritative sources; preserve licenses/notices. Contributors must identify whether a framework is final, draft, voluntary, regulatory or community guidance and avoid certification language.
