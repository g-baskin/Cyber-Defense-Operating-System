# CDOS Development Roadmap

**Updated 2026-12-16 UTC | v0.3.0 | G1 foundation plus G2/G3 synthetic slices in progress | Next: ENG-014, ENG-015, ENG-016, ENG-019, ENG-029/030 | No production-ready release.**

## Start here — coding agent handoff

1. Read [AGENTS.md](AGENTS.md) and the [CLI handoff guide](docs/CLI-HANDOFF.md).
2. Reconcile the latest commit, CI evidence and worktree with the engineering checkpoint below.
3. Read the [engineering backlog](docs/ENGINEERING-BACKLOG.md) for dependencies and acceptance IDs. Follow the [G0 decision](docs/G0-READINESS.md) and the [validation plan](docs/VALIDATION-PLAN.md) before starting a new work package.
4. The maintainer authorized G1–G3 synthetic work on 2026-12-15 ([G0 record §7](docs/G0-READINESS.md)). Next dependency-ordered work: ENG-007 durable jobs, ENG-011 source inventory, then ENG-008 evidence and ENG-012 fixture adapter. No live integration (G4) or regulated production (G5).

This roadmap is the authoritative mutable package-status register. Update it at each engineering checkpoint; the backlog defines scope, dependencies and acceptance criteria. Gate decisions and executed evidence remain in their linked records and cannot be overridden by this status table.

## Current engineering checkpoint

- **Last verified documentation commit:** [`a4b92954a218e0df00767c1d24e9c6fcd84138c7`](https://github.com/g-baskin/Cyber-Defense-Operating-System/commit/a4b92954a218e0df00767c1d24e9c6fcd84138c7).
- **Latest baseline CI:** [run 11](https://github.com/g-baskin/Cyber-Defense-Operating-System/actions/runs/49688984330), 62 tests passed (46 software / 16 PostgreSQL integration); lint, strict type checking, build, SBOM and dependency audit also passed. The result is historical and scoped to that commit, not evidence for future code.
- **G0:** Conditional go through ENG-005 and the model-disabled subset of ENG-029.
- **G1:** Incomplete; independent acceptance, complete jobs/evidence/catalog/harness and security verification are outstanding.
- **G2/G3:** Work authorized by the maintainer on 2026-12-15 (synthetic only); neither gate is passed. G4/G5 require separate approval.
- **Progress:** 32 core packages: 14 tested-pass (bounded), 1 review, 4 in progress, 13 planned or blocked; plus 10 extension packages (1 tested-pass, 1 review, 1 in progress, 7 planned).

Status meanings: `tested-pass` = the stated scope has evidence (remaining subcases stay open); `review` = a maintainer/reviewer decision is pending; `in progress` = partial implementation or active work; `ready` = next eligible for scoped intake and preflight, not blanket coding authorization; `blocked` = unresolved prerequisite/gate in the current tranche; `planned` = later work not yet scheduled for intake. `tested-fail` and `accepted` may be used only with recorded evidence/review.

| Work package | Gate | Status | Evidence or next action |
| --- | --- | --- | --- |
| ENG-001 — Architecture and readiness review | G0 | Review | [G0 decision](docs/G0-READINESS.md); finalize remaining owners, ADRs, source permissions, preflight and risk review |
| ENG-002 — Repository scaffold and secure SDLC | G1 | Tested-pass | [Scaffold](docs/evidence/G1-SCAFFOLD-VERIFICATION.md); complete local Compose, remaining scans and review |
| ENG-003 — PostgreSQL isolation and persistence | G1 | Tested-pass | [Isolation evidence](docs/evidence/ENG-003-DATABASE-ISOLATION.md); local Compose and independent review remain |
| ENG-004 — Development identity and authorization | G1 | Tested-pass | [Identity evidence](docs/evidence/ENG-004-IDENTITY-AUTHORIZATION.md); expanded object/resource checks and worker revocation remain |
| ENG-005 — Protected audit | G1 | Tested-pass | [Audit evidence](docs/evidence/ENG-005-PROTECTED-AUDIT.md); bounded protected reads only; durable job/export and source-time audit integration remain |
| ENG-006 — Connector/query contracts | G1 | Tested-pass | [Connector evidence](docs/evidence/ENG-006-CONNECTOR-CONTRACTS.md); adapter execution limits, execution-time recheck and connector audit remain (ENG-007/012) |
| ENG-007 — Durable jobs and transactional audit | G1 | Tested-pass | [Jobs evidence](docs/evidence/ENG-007-DURABLE-JOBS.md); SECURITY DEFINER audit function needs security review; no separate worker process yet |
| ENG-008 — Evidence and records contracts | G1 | Tested-pass | [Evidence records](docs/evidence/ENG-008-EVIDENCE-RECORDS.md); file export, retention and hold management are ENG-024 |
| ENG-009 — Synthetic two-tenant harness | G1 | Tested-pass | [Harness evidence](docs/evidence/ENG-009-SYNTHETIC-HARNESS.md); F01 only; Compose demo and further families remain |
| ENG-010 — Offline approved catalog | G1 | Tested-pass | [Catalog evidence](docs/evidence/ENG-010-OFFLINE-CATALOG.md); synthetic candidate profile only; tenant-scoped use and OCSF mapping content remain |
| ENG-011 — Source inventory | G2 | Tested-pass | [Inventory evidence](docs/evidence/ENG-011-SOURCE-INVENTORY.md); admin-only mutation by design; no REST endpoints |
| ENG-012 — Local fixture adapter | G2 | Tested-pass | [Adapter evidence](docs/evidence/ENG-012-FIXTURE-ADAPTER.md); no paging cursor; runtime egress test (S02b) open |
| ENG-013 — OCSF network mapping | G2 | Tested-pass | [Mapping evidence](docs/evidence/ENG-013-OCSF-NETWORK-MAPPING.md); OCSF 1.10.0 subset and validator ([G0-05](docs/evidence/G0-05-OCSF-TARGETED-IMPORT.md)); mappings remain candidates pending review |
| ENG-014 — Telemetry health evaluation | G2 | In progress | Seven-axis health and expected-vs-observed evaluator under implementation |
| ENG-015 — Findings and redacted report | G2 | Blocked | G2 approval; ENG-008/014 |
| ENG-016 — Network vertical-slice demo | G2 | Blocked | G2 approval; ENG-009/015 and adversarial verification |
| ENG-017 — Authentication and cloud audit families | G3 | Tested-pass | [Families evidence](docs/evidence/ENG-017-AUTH-CLOUD-FAMILIES.md); candidates only; array targets not projected |
| ENG-018 — Synthetic input format onboarding | G3 | Tested-pass | [Onboarding evidence](docs/evidence/ENG-018-FORMAT-ONBOARDING.md); decision persistence/audit and catalog-first path remain |
| ENG-019 — Documentation version lifecycle | G3 | In progress | Change candidates, diff, review, rollback and mapping impact under implementation |
| ENG-020 — ATT&CK and OCSF knowledge | G3 | In progress | ATT&CK Enterprise 20.1 minimized subset imported ([evidence](docs/evidence/G0-06-ATTACK-KNOWLEDGE-IMPORT.md)); redistribution review, OCSF metadata and use-case requirements remain |
| ENG-021 — Data quality and source ownership | G3 | Planned | ENG-014/017/018 |
| ENG-022 — Detection applicability | G3 | Planned | ENG-020/021 |
| ENG-023 — Telemetry workspace | G3 | Planned | Reviewed frontend stack and stable authorized API; ENG-004/015/018/021/022 |
| ENG-024 — Retention/hold and export | G3 | Planned | ENG-008/015 |
| ENG-025 — Local operation and recovery | G3 | Planned | ENG-007/016/024 |
| ENG-026 — Release assurance | G3 | Planned | Full P1 scope, including AI work, and independent verification |
| ENG-027 — First live read-only lab connector | G4 | Planned | G3 acceptance and separate authorized synthetic lab gate |
| ENG-028 — Regulated production readiness | G5 | Planned | Separate scoped approval, operating evidence and independent assessment |
| ENG-029 — AI inventory and control contracts | G1 | In progress | Persistence, evidence minimization and AI framework register under implementation |
| ENG-030 — Synthetic AI inventory/control fixture | G2 | Blocked | G2 approval; ENG-009/010/029 and G0-13 preflight |
| ENG-031 — AI operation and agent telemetry | G3 | Planned | ENG-013/014/017/029/030 |
| ENG-032 — AI assurance registry/workspace | G3 | Planned | ENG-019/023/030/031; AI validation and scoped framework mapping |

### Synthetic extension packages (backlog §2a, maintainer-authorized 2026-12-15)

| Work package | Gate | Status | Evidence or next action |
| --- | --- | --- | --- |
| ENG-033 — Agent, skill and tool registry | G3-ext | Tested-pass | [Registry evidence](docs/evidence/ENG-033-AGENT-REGISTRY.md); execution disabled; decisions not yet audited (V19 blocked) |
| ENG-034 — Approval and autonomy policy | G3-ext | Review | PR open; rebasing onto migration 0006 |
| ENG-035 — Workflow and playbook definitions | G3-ext | Planned | After ENG-034 |
| ENG-036 — Case and investigation model | G3-ext | Planned | After ENG-015 |
| ENG-037 — Tenant context memory | G3-ext | Planned | After ENG-033 |
| ENG-038 — ATT&CK coverage and detection assurance | G3-ext | Planned | After ENG-022 |
| ENG-039 — Compliance control framework mapping | G3-ext | In progress | [Controls evidence](docs/evidence/ENG-039-COMPLIANCE-CONTROLS.md): NIST CSF 2.0 and SP 800-53 r5.2.0 catalogs plus a candidate mapping; ENG-008 integration and OSCAL export remain |
| ENG-040 — Security context graph | G3-ext | Planned | After ENG-036 |
| ENG-041 — Threat intelligence records | G3-ext | Planned | After ENG-040 |
| ENG-042 — Management workspace and metrics | G3-ext | Planned | After ENG-023/036/038 |

Engineering counts measure packages, not elapsed time, product completeness, compliance or acceptance. Code changes require fresh scoped tests and corresponding evidence. See [CLI end-of-session checklist](docs/CLI-HANDOFF.md#session-end-and-handoff).

## P0 — Foundation

| ID | Deliverable | State | Evidence / next action |
| --- | --- | --- | --- |
| P0.1 | Capability model | Completed | [README](README.md) |
| P0.2 | Separate private research location | Completed | Maintainer's private research, not in public repository |
| P0.3 | Initial comparative research and lessons | Completed | Private only; no external application code copied |
| P0.4 | Independent development guidance | Completed | [AGENTS](AGENTS.md), [CONTRIBUTING](CONTRIBUTING.md) |
| P0.5 | Product requirements + telemetry/vendor knowledge | Draft completed, review pending | [PRD](PRD.md), [Telemetry Knowledge](docs/TELEMETRY-KNOWLEDGE.md), [Vendor Registry](docs/VENDOR-DOCUMENTATION-REGISTRY.md); [Regulated enterprise assurance baseline](docs/REGULATED-ENTERPRISE-REQUIREMENTS.md); evaluate self-hosted-first/managed-hybrid recommendation |
| P0.6 | System architecture, stack, trust boundaries and architecture decisions | Draft completed, review pending | [Architecture and ADRs](docs/ARCHITECTURE.md): API-first modular monolith, OCSF 1.10.0 candidate pin, local synthetic fixture, PostgreSQL scoped evidence and jobs, deployment/responsibility boundaries, REG-01–REG-12 traceability. Approve decisions and verify exact artifacts before implementation. |
| P0.7 | Engineering backlog and validation plan | Active implementation baseline, review pending | [Engineering backlog](docs/ENGINEERING-BACKLOG.md), [validation plan](docs/VALIDATION-PLAN.md); 32 dependency-ordered packages including AI assurance. Traceability and bounded executed evidence recorded; remaining tests stay unverified. |
| P0.8 | Threat model, security policies and AI assurance | Draft completed, review pending | [Threat model](docs/THREAT-MODEL.md), [security policies](docs/SECURITY-POLICIES.md), [AI governance](docs/AI-GOVERNANCE.md): AI-001–020, AI-T01–15, framework and telemetry model. Operating verification and independent assessment remain incomplete. |
| P0.9 | Implement first synthetic telemetry intelligence vertical slice | In progress: G1 through ENG-005 tested read-only boundary | Scaffold, PostgreSQL tenant isolation, development identity/authorization, protected audit, model-disabled AI contract, locks and SBOM; 62 tests passed in hosted CI run 11. Next: ENG-006 connector/query contracts. Durable jobs, evidence, actual exports, normalization and G2 remain open. [Scaffold verification](docs/evidence/G1-SCAFFOLD-VERIFICATION.md); [database verification](docs/evidence/ENG-003-DATABASE-ISOLATION.md); [identity verification](docs/evidence/ENG-004-IDENTITY-AUTHORIZATION.md); [audit verification](docs/evidence/ENG-005-PROTECTED-AUDIT.md). |

## Readiness gates

[G0 readiness](docs/G0-READINESS.md): **conditional go** through the tested ENG-005 protected read-only audit boundary and the model-disabled contract subset of ENG-029. G1 secure foundation is not complete and G2 is not authorized. G3 is complete P1; G4 is a separately authorized non-production live adapter; G5 is scoped regulated production. Gate requirements, blockers and evidence are defined in the [validation plan](docs/VALIDATION-PLAN.md).

## P1 — Telemetry Intelligence MVP
- Versioned vendor source registry/profile lifecycle and official standards ingestion.
- Synthetic reference source and schema-mapped network/authentication/cloud audit plus AI operation/agent activity fixture candidates.
- Catalog-first and sample-first source onboarding, bounded metadata discovery.
- Expected/configured/accessible/observed/adequate/tested telemetry states, field completeness, time quality and evidence.
- Initial source owner inventory, evidence-backed gaps and report export.
- Self-hosted demo; no mandatory paid service; approved vendor documentation profiles and synthetic fixture only. Live read-only adapters require G4.
- AI system/use-case inventory, AI framework evidence and model-disabled agent control contracts; no provider/model invocation.
- Validation and security gates in PRD and regulated assurance requirements: synthetic-only, read-only, authorization, provenance, audit, redaction and failure tests. No regulated production workload or production deployment claims.

## Subsequent milestones (proposed)
| Phase | Deliverable |
| --- | --- |
| P2 | Connector SDK, federated query plan, enterprise context graph, detection validation, framework evidence and hybrid worker prototype; enterprise identity, retention, crypto, isolation and recovery tests |
| P3 | Governed specialized agents, threat intelligence/hunt, workflows and human-approved response; regulated production gate requires scoped assessment, evidence, customer approval and applicable authorization/attestation |
| P4 | Expanded exposure and continuous security control assessment, optional managed deployment and contributor ecosystem |
| P5 | Further native storage optionality, enterprise hardening and extension marketplace only after proof and security review |

Maintain explicit status for documented profile vs reviewed mapping vs implemented connector vs verified support. No schedule, budget or production commitments without maintainer decisions. Public requirements never include private comparative analysis or client data.

## Regulated deployment gate

The [assurance baseline](docs/REGULATED-ENTERPRISE-REQUIREMENTS.md) is a cross-cutting requirement, not a separate postponed compliance feature. No formal approval or readiness status may be claimed before verification for the particular operating boundary. Maintain scoped control-register, test evidence, responsibility matrix and independent review where required.
