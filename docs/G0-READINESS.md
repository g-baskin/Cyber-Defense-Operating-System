# G0 — Implementation Readiness Decision Record

**Version 0.5 | 2026-12-16 UTC | Status: conditional go through tested ENG-005 protected read-only audit boundary; G1 and G2 not approved complete.**

The maintainer directed the project to proceed beyond P0.7/P0.8 planning and placed AI/agentic governance at the forefront. This record converts that direction into a controlled pre-implementation gate. It is not a production approval, security acceptance, procurement decision or regulated deployment authorization.

G0 documents: [PRD](../PRD.md), [architecture](ARCHITECTURE.md), [regulated requirements](REGULATED-ENTERPRISE-REQUIREMENTS.md), [AI baseline](AI-GOVERNANCE.md), [engineering backlog](ENGINEERING-BACKLOG.md), [validation plan](VALIDATION-PLAN.md), [threat model](THREAT-MODEL.md), [security policies](SECURITY-POLICIES.md).

## 1. Decision

**Decision:** ENG-002 through ENG-005 (bounded synthetic foundation, development identity and protected read-only audit) may proceed as tested foundation work, together with the model-disabled contract subset of ENG-029. P0.9 remains synthetic and non-production. Connectors, durable job/export audit integration, normalization and G2 require their own dependent controls and tests. No live vendor or model provider, customer data, external runtime egress, source-system writes, public deployment or regulatory claim is authorized.

Approved design direction for implementation planning:

- self-hosted-first, API-first modular monolith with separate API/worker processes;
- PostgreSQL scoped persistence and durable jobs, tenant IDs from day one, RLS as defense-in-depth with separated roles;
- typed bounded connector contracts and a local enumerated fixture adapter first;
- OCSF 1.10.0 candidate baseline subject to exact artifact/license/digest verification;
- native semantic evidence and provenance retained separately from canonical mapping;
- deterministic policy, identity, audit and evidence outside any model;
- model-neutral AI inventory/telemetry/assurance primitives in G1–G3; no actual model execution in P1;
- Docker Compose local evaluation candidate, loopback and synthetic fixtures, no mandatory paid service;
- P0.9 G1 secure foundation, then G2 first deterministic network-telemetry vertical slice; complete P1 is G3 and includes AI synthetic telemetry;
- live Splunk or other adapters, enterprise identity, model providers, agents, hybrid/SaaS and regulated production remain separate later gates.

This is a design direction. Proposed technology choices become implementation dependencies only after exact verified pin and compatibility evidence.

## 2. P0 planning completeness review

| Area | Required artifact | Review status | Outstanding |
| --- | --- | --- | --- |
| Product scope | PRD v0.2 plus AI requirements | Prepared | Maintainer final scope review during first P0.9 pull request; changes use ADR/PRD review |
| Telemetry knowledge | Profiles, documentation lifecycle and vendor source registry | Prepared | Exact permitted artifacts/snapshots chosen per first fixture |
| Regulated design | REG-01–REG-12 and source register | Prepared | Operating/assessor/customer applicability deferred to real deployment |
| Architecture | P0.6 logical boundaries and candidate stack | Prepared | Exact dependency/image/schema pins and compatibility proof |
| Engineering sequence | ENG packages, dependencies and gates | Prepared | Assign accountable owner/reviewer per active task |
| Validation | V/S/A groups, synthetic fixture cases and evidence manifest | Prepared/unrun | Convert first groups to executable tests; no pass claimed |
| Threat/security | Trust boundaries, TM/AI-T risks and POL controls | Prepared/unverified | Reassess each implemented boundary and record actual results |
| AI/agentic | AI inventory, telemetry, frameworks, controls and future agent gate | Prepared | Pin framework releases and implement model-disabled P1 schema/policy tests |
| License/provenance | Apache-2.0 original code and external source review policy | Prepared | Per-dependency/standard/dataset SPDX, rights and notices |
| Private research separation | No competitor research or real client data in public repo | Confirmed design rule | Continuously verify commits/issues/fixtures |

## 3. Blocking preflight register

Every item needs artifact/evidence in the repository before dependent functional code. Do not fabricate versions or hashes.

| ID | Preflight item | Acceptance evidence | Status |
| --- | --- | --- | --- |
| G0-01 | Select exact Python runtime patch and supported platform; verify lifecycle | Official source URL, exact version, installer/base artifact digest, supported architectures and verification record | Closed for scaffold: Python 3.13.18 and OCI index digest recorded; platform child digest remains deployment-specific |
| G0-02 | Resolve exact FastAPI/Pydantic/SQLAlchemy/Alembic/pytest and tooling set | Lockfile with hashes, licenses, dependency review, minimal import/test and SBOM output | Closed for scaffold: exact lock, hash export, audit, build and SBOM verified locally; distribution license review remains before release |
| G0-03 | Select exact supported PostgreSQL 16 patch/container artifact | Official image/source, immutable digest, license, supported status; DB/RLS/role integration smoke test | Closed for ENG-003 CI boundary: pinned 16.16 Linux/amd64 image executed; migrations, roles, forced RLS and tenant isolation passed. Local Compose remains unexecuted |
| G0-04 | Select exact frontend runtime/package manager/React/TypeScript versions or formally defer UI scaffold | Lockfile, integrity/provenance, license and build test; no UI dependency required for first backend slice if deferred | Closed for scaffold (2026-12-15, ENG-023B): Node.js 22.17.0 with bundled npm 11.6.2, React 19.3.1, TypeScript 6.0.3, Vite 8.4.4; exact pins, `web/package-lock.json` with integrity hashes, licenses, `npm audit --omit=dev` (0 found) and local lint/typecheck/test/build recorded in [dependency baseline](DEPENDENCY-BASELINE.md#frontend-web-workspace) and [evidence](evidence/ENG-023B-FRONTEND-SCAFFOLD.md). Distribution license/notice review and independent review remain outstanding |
| G0-05 | Verify OCSF 1.10.0 release artifact | Official tag/commit and authorized artifact digest/license/notices; selected class/profile validation, stored metadata; no unreviewed full redistribution | Metadata closed: tag, commit, archive digest and Apache-2.0 verified. Targeted import plus validator done (bounded): network_activity, authentication, api_activity subset with digest manifest and structural validator; OCSF 1.10.0 has no AI/agent activity class (only the `ai_operation` profile). Evidence: [G0-05](evidence/G0-05-OCSF-TARGETED-IMPORT.md). Independent review pending |
| G0-06 | Select limited ATT&CK data artifact only when ENG-020 begins | Official STIX/release/version/license/digest and approved identifiers; not required for G1/G2 | Artifact pinned 2026-12-15: Enterprise ATT&CK 20.1, `mitre-attack/attack-stix-data` tag `v20.1` commit `f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7`, SHA-256 `539a843a…10b5`; MITRE terms and attribution recorded; minimized subset imported ([evidence](evidence/G0-06-ATTACK-KNOWLEDGE-IMPORT.md)). Independent review outstanding |
| G0-07 | Pin AI framework register | Exact final/community/draft status and dates for NIST AI RMF/600-1/218A/AI 100-2, MITRE ATLAS, OWASP 2026; ISO link-only restriction; OMB/FINRA/OCC applicability note | Prepared for contract scaffold; artifact digests/version metadata remain before framework ingestion |
| G0-08 | Define repository scaffold and license/notice locations | Reviewed tree, module responsibilities, LICENSE retained, NOTICE/third-party inventory process and no external app code | Closed for scaffold; Apache-2.0 retained and original module boundaries documented |
| G0-09 | Define local network/secret/test boundary | Compose/network diagram, loopback binding, generated secret mechanism, no runtime external egress, two synthetic tenants, approved fixture directory and startup refusal | Partially closed: CI PostgreSQL bound to loopback with run-scoped role credentials and two-tenant isolation tests; local Compose and complete runtime egress enforcement remain unexecuted |
| G0-10 | Establish CI/review/security baseline | Minimal permissions, untrusted PR isolation, secret/SAST/SCA/license/container checks selected, branch/release policy documented | Partial: first read-only pinned workflow passed on commit `d8ffaf8`; secret scanning, license, container and branch/release controls remain open |
| G0-11 | Assign first task ownership/review | ENG-001–ENG-009 owners/reviewers or maintainer acting roles with explicit independent security review point | Maintainer acting owner; independent security reviewer remains required before G1 completion |
| G0-12 | Approve first fixture design | Independent synthetic F01 network record/profile/mapping expectation, fixed clock and negative cases, no proprietary/customer data | Design closed; record generation and mapping tests not implemented |
| G0-13 | Approve first AI fixture/design | Synthetic AI system/agent/tool/provider inventory and AI operation events, no copied provider payload, model-disabled policy test, framework mapping fixture | Design closed; contract/model-disabled tests implemented; event records and framework mapping remain open |
| G0-14 | Create initial evidence manifest format | Machine-readable schema for task/requirement/threat/test/artifact/expected/actual/status/reviewer; sample remains not_run | Closed for initial format: schema and validated `V01` not-run sample committed |
| G0-15 | Run pre-implementation security and provenance review | No real secret/data, no unintended egress, licenses/right-to-use reviewed, critical design blocker triaged | Closed for bounded scaffold only; repeat for persistence, images, schemas and every later tranche |

**Gate rule:** documentation work and controlled artifact verification may proceed. Product source scaffolding begins only when G0-01 through G0-05 and G0-08 through G0-12 plus G0-14/15 are closed or a documented nonblocking deferral is approved. G0-04 may be deferred until UI work. G0-06 is intentionally G3. G0-07 metadata must be sufficient for AI schema/mapping work. G0-13 closes before AI fixture functionality, not before the non-AI network G2 slice.

## 4. Initial technology decision constraints

Candidate versions from architecture are not automatically “latest.” Prefer a supported, stable, security-maintained release compatible with dependencies and test environment. Record decision in a per-component manifest, not prose alone. Use immutable artifact identity/digest; lock transitive packages. A newer upstream version after pin does not silently update CDOS. Security updates follow reviewed change and regression tests.

- Python: 3.13 candidate. If supported dependency/security/platform review favors 3.14 or another maintained release, record ADR change before scaffold. No dependency may force an unsupported runtime.
- PostgreSQL: major 16 candidate, supported upstream; select a current supported patch and immutable image digest during preflight. Runtime role cannot own tables or bypass RLS; actual test required.
- OCSF: 1.10.0 candidate because architecture selected it, not because a moving “latest” tag is sufficient. Verify official immutable tag/commit, license, artifact digest and targeted AI/network classes.
- Backend libraries: exact versions chosen through compatibility resolution, license/security review and a minimal reproducible environment; do not hand-enter guessed package hashes.
- Frontend: may follow backend vertical slice. If scaffolded, exact runtime/package locks and supply-chain controls are required.
- Containers: pin base images by digest, run non-root, minimal packages/permissions, health/resource limits, no baked secrets; Compose remains evaluation-only.
- AI: no model SDK/provider is a G1/G2 dependency. Registry, evidence and policy contracts use original typed schemas. Adding a provider requires separate G4/P2 assessment.

## 5. First implementation tranche after G0

The first implementation change must remain reviewable and cannot silently include all P0.9 features:

1. ENG-002 minimal source/test/package scaffold, license/notice and controlled Compose skeleton.
2. ENG-003 persistence migrations, two tenant fixtures and role/RLS tests.
3. ENG-004 deterministic development identity/authorization and production-mode refusal.
4. ENG-005 audit contract and failure behavior.
5. ENG-006/007 bounded connector/job contracts without live sources.
6. ENG-008 evidence contract.
7. ENG-009 synthetic harness.
8. ENG-010 offline approved catalog and immutable profile/mapping metadata after ENG-001 review and other dependencies.
9. Complete ENG-029 AI inventory/evidence/model-disabled policy contracts after ENG-008 and relevant AI preflight.
10. Reconcile all G1 packages, executed applicable V/S/A tests, risks, local operation and security controls. Obtain independent review and an explicit G1/gate decision before beginning G2 fixture mapping and assessment. See the [roadmap checkpoint](../ROADMAP.md) for current package status and [CLI handoff](CLI-HANDOFF.md) for work intake.

Each commit/PR identifies task IDs, requirement IDs, tests, threat/policy impacts, exact artifacts and limitations. If a required test cannot run, mark blocked/not_run, not pass. No UI, AI provider, live Splunk/PAN-OS or real telemetry in first tranche.

## 6. AI-at-the-forefront decisions

- AI inventory and telemetry are customer defense capabilities, not solely internal CDOS controls.
- Treat agent, model, provider, tool, memory/retrieval source, evaluation and policy as separately versioned assets.
- Add synthetic AI-operation event coverage to G3 P1 alongside network, authentication and cloud audit.
- Begin AI schema/policy/evidence primitives in G1 while all model/tool execution is disabled.
- Keep security authorization independent of model behavior and record evidence/rationale without private chain-of-thought.
- Pin final/draft/community status for AI frameworks; monitor NIST AI RMF revision and do not silently replace mappings.
- High-impact or regulated AI use requires use-case-specific human oversight, evaluation and approval; CDOS does not issue universal AI compliance scores.
- Agent protocols and frameworks remain replaceable adapters behind typed capability contracts. Framework popularity does not grant trust or permission.

## 7. G0 approval evidence and next decision

### Maintainer scope authorization, 2026-12-15

The maintainer (repository owner, acting accountable owner for ENG-001 through ENG-032) authorized implementation work to proceed through G1, G2 and G3 (complete P1) under these unchanged conditions: synthetic data only, read-only toward sources, no live vendor connection, no model/provider invocation, no external runtime egress, no customer data, no source-system writes. The maintainer also acts as the ENG-001 design reviewer for the recorded ADR direction.

This authorization lets dependency-ordered work packages begin without a separate per-gate approval request. It does **not** mark any gate as passed or accepted: each gate still requires its executed tests and evidence, and the independent security review required for G1 completion and release (ENG-026) remains outstanding and cannot be satisfied by the maintainer or an AI agent. G4 (live lab adapter) and G5 (regulated production) still require separate, explicit approval.


User direction on 2026-12-15 authorizes preparation of this gate and movement toward the next milestone. It does not by itself assert that open technical evidence exists. Record an explicit G0 result only after closing the blocking items:

- **GO:** blocking preflight closed, no unresolved critical design blocker, scope/owners accepted; begin P0.9 G1.
- **CONDITIONAL GO:** only named nonblocking items deferred with owner/expiry and no weakened trust boundary.
- **NO-GO:** unapproved source/license, unresolved isolation/secret/egress concern, incompatible dependency, missing test boundary or other nonwaivable blocker.

Current result: **CONDITIONAL GO — through the tested ENG-005 protected read-only audit boundary only.** Local checks and hosted CI run 10 support those narrow claims. G1 remains incomplete: connectors, durable jobs and transactional audit, evidence and actual exports, complete fixture controls, local Compose, failure recovery, additional supply-chain controls and independent review remain open. ENG-006 is next. G2 is not authorized. These synthetic results do not establish enterprise identity, complete engineering, regulatory or production readiness.

### Status note, 2026-12-16

No change to the G0 result. The owner, ADR and source-permission decisions that ENG-001 still
needs, and the later gate decisions, are collected in the
[maintainer sign-off packet](assurance/MAINTAINER-SIGNOFF-PACKET.md).
