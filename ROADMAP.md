# CDOS Development Roadmap

**Updated 2026-12-16 UTC | v0.4.0 | G1 foundation plus G2/G3 synthetic slices implemented and tested in bounded scope | Next: independent review, V14 real-browser run, S08 release supply-chain scans and signing, ENG-001 owner decisions | No production-ready release.**

## Start here — coding agent handoff

1. Read [AGENTS.md](AGENTS.md) and the [CLI handoff guide](docs/CLI-HANDOFF.md).
2. Reconcile the latest commit, CI evidence and worktree with the engineering checkpoint below.
3. Read the [engineering backlog](docs/ENGINEERING-BACKLOG.md) for dependencies and acceptance IDs. Follow the [G0 decision](docs/G0-READINESS.md) and the [validation plan](docs/VALIDATION-PLAN.md) before starting a new work package.
4. The maintainer authorized G1–G3 synthetic work on 2026-12-15 ([G0 record §7](docs/G0-READINESS.md)). Every G1–G3 and extension package now has bounded tested evidence; remaining work is listed per row and in the [release risk review](docs/assurance/RISK-REVIEW.md). No live integration (G4) or regulated production (G5).

This roadmap is the authoritative mutable package-status register. Update it at each engineering checkpoint; the backlog defines scope, dependencies and acceptance criteria. Gate decisions and executed evidence remain in their linked records and cannot be overridden by this status table.

## Current engineering checkpoint

- **Last verified main commit:** [`05adb28`](https://github.com/g-baskin/Cyber-Defense-Operating-System/commit/05adb280b7f2a8699b46a169ba9cbdd40483f560) (#48), hosted CI [run 49739562033](https://github.com/g-baskin/Cyber-Defense-Operating-System/actions/runs/49739562033) passed (`verify` with PostgreSQL integration, `web`, `assurance`). Results are scoped to that commit, not evidence for later code.
- **Traceability:** generated per commit by `scripts/build_traceability.py` and uploaded by the CI `assurance` job; it is the authoritative requirement-to-evidence view (pass / partial / blocked), not a committed file.
- **G0:** Conditional go; ENG-001 owner, ADR and source-permission decisions remain in review.
- **G1:** Implemented and tested in bounded scope; independent acceptance and security review outstanding.
- **G2/G3:** All packages implemented on synthetic data with bounded tested evidence; neither gate is passed. Open release-gate items: V14 real-browser/assistive-technology run, V15 launch from approved signed artifacts (S08d signing planned), S08a/S08c scans and vulnerability triage, S10a Python license review, V00/A08 evidence, independent review of every package. All P1 critical/high risks stay open with owners; none waived.
- **G4/G5:** Not started; require separate maintainer approval.
- **Pending merge (2026-12-16):** #51 to #60 (including V14 keyboard browser run and V15 artifact launch) carry new evidence; package rows change when each merges. Decisions needed: [maintainer sign-off packet](docs/assurance/MAINTAINER-SIGNOFF-PACKET.md).
- **Merged (2026-12-16, PR #64 as `dc7e5bf`, v0.5.1):** ENG-023e header identity (role first, short IDs with full ID on hover/focus, narrow-width wrap); PR CI [run 49876305948](https://github.com/g-baskin/Cyber-Defense-Operating-System/actions/runs/49876305948) passed `verify`, `assurance` and `web`. The 390px Sources table defect is addressed by ENG-023f.
- **Merged (2026-12-16, PR #65 as `158fcf3`, v0.6.0):** ENG-009b stable local development token for the tenant A analyst in the database browser harness ([evidence](docs/evidence/ENG-009B-STABLE-DEV-TOKEN.md)); PR CI [run 49882084062](https://github.com/g-baskin/Cyber-Defense-Operating-System/actions/runs/49882084062) passed.
- **Pending merge (2026-12-17, v0.7.1):** ENG-023f phone-width layout: tables keep whole words and scroll inside their frame; the menu stacks above content below 40rem ([evidence](docs/evidence/ENG-023F-PHONE-LAYOUT.md)). Source health merged as ENG-023g (#67, v0.7.0); next G3 UI gaps: Findings and Coverage screens.
- **Progress:** 32 core packages: 28 tested-pass (bounded), 1 review (ENG-001), 1 tested-pass groundwork with gate open (ENG-026), 2 planned behind later gates (ENG-027/028); 10 extension packages: 10 tested-pass (bounded).

Status meanings: `tested-pass` = the stated scope has evidence (remaining subcases stay open); `review` = a maintainer/reviewer decision is pending; `in progress` = partial implementation or active work; `ready` = next eligible for scoped intake and preflight, not blanket coding authorization; `blocked` = unresolved prerequisite/gate in the current tranche; `planned` = later work not yet scheduled for intake. `tested-fail` and `accepted` may be used only with recorded evidence/review.

| Work package | Gate | Status | Evidence or next action |
| --- | --- | --- | --- |
| ENG-001 — Architecture and readiness review | G0 | Review | [G0 decision](docs/G0-READINESS.md); finalize remaining owners, ADRs, source permissions, preflight and risk review |
| ENG-002 — Repository scaffold and secure SDLC | G1 | Tested-pass | [Scaffold](docs/evidence/G1-SCAFFOLD-VERIFICATION.md), [container launch](docs/evidence/ENG-025B-CONTAINER-LAUNCH.md); remaining scans and independent review |
| ENG-003 — PostgreSQL isolation and persistence | G1 | Tested-pass | [Isolation evidence](docs/evidence/ENG-003-DATABASE-ISOLATION.md); independent review remains |
| ENG-004 — Development identity and authorization | G1 | Tested-pass | [Identity evidence](docs/evidence/ENG-004-IDENTITY-AUTHORIZATION.md); development identity only; enterprise IdP is later |
| ENG-005 — Protected audit | G1 | Tested-pass | [Audit evidence](docs/evidence/ENG-005-PROTECTED-AUDIT.md); SECURITY DEFINER functions need security review |
| ENG-006 — Connector/query contracts | G1 | Tested-pass | [Connector evidence](docs/evidence/ENG-006-CONNECTOR-CONTRACTS.md) |
| ENG-007 — Durable jobs and transactional audit | G1 | Tested-pass | [Jobs evidence](docs/evidence/ENG-007-DURABLE-JOBS.md); no separate worker process yet |
| ENG-008 — Evidence and records contracts | G1 | Tested-pass | [Evidence records](docs/evidence/ENG-008-EVIDENCE-RECORDS.md) |
| ENG-009 — Synthetic two-tenant harness | G1 | Tested-pass | [Harness evidence](docs/evidence/ENG-009-SYNTHETIC-HARNESS.md) |
| ENG-010 — Offline approved catalog | G1 | Tested-pass | [Catalog evidence](docs/evidence/ENG-010-OFFLINE-CATALOG.md); catalog content remains candidate pending review |
| ENG-011 — Source inventory | G2 | Tested-pass | [Inventory evidence](docs/evidence/ENG-011-SOURCE-INVENTORY.md) |
| ENG-012 — Local fixture adapter | G2 | Tested-pass | [Adapter evidence](docs/evidence/ENG-012-FIXTURE-ADAPTER.md); runtime egress denial (S02b) verified in [container launch](docs/evidence/ENG-025B-CONTAINER-LAUNCH.md) |
| ENG-013 — OCSF network mapping | G2 | Tested-pass | [Mapping evidence](docs/evidence/ENG-013-OCSF-NETWORK-MAPPING.md); mappings remain candidates pending review |
| ENG-014 — Telemetry health evaluation | G2 | Tested-pass | [Health evidence](docs/evidence/ENG-014-TELEMETRY-HEALTH.md) |
| ENG-015 — Findings and redacted report | G2 | Tested-pass | [Findings evidence](docs/evidence/ENG-015-FINDINGS-REPORT.md), [findings/health API](docs/evidence/ENG-023D-FINDINGS-HEALTH-API.md) |
| ENG-016 — Network vertical-slice demo | G2 | Tested-pass | [Demo and adversarial suite](docs/evidence/ENG-016-DEMO-ADVERSARIAL.md), [DEMO](docs/DEMO.md), [collection-to-normalization hand-off](docs/evidence/ENG-016B-COLLECT-NORMALIZE.md) (ENG-016b) |
| ENG-017 — Authentication and cloud audit families | G3 | Tested-pass | [Families evidence](docs/evidence/ENG-017-AUTH-CLOUD-FAMILIES.md); candidates only |
| ENG-018 — Synthetic input format onboarding | G3 | Tested-pass | [Onboarding evidence](docs/evidence/ENG-018-FORMAT-ONBOARDING.md) |
| ENG-019 — Documentation version lifecycle | G3 | Tested-pass | [Lifecycle evidence](docs/evidence/ENG-019-DOC-LIFECYCLE.md) |
| ENG-020 — ATT&CK and OCSF knowledge | G3 | Tested-pass | [Use-case evidence](docs/evidence/ENG-020-DETECTION-USECASES.md), [ATT&CK import](docs/evidence/G0-06-ATTACK-KNOWLEDGE-IMPORT.md); redistribution review remains |
| ENG-021 — Data quality and source ownership | G3 | Tested-pass | [Quality evidence](docs/evidence/ENG-021-DATA-QUALITY.md) |
| ENG-022 — Detection applicability | G3 | Tested-pass | [Applicability evidence](docs/evidence/ENG-022-DETECTION-APPLICABILITY.md); data suitability only, never detection effectiveness |
| ENG-023 — Telemetry workspace | G3 | Tested-pass | [API](docs/evidence/ENG-023A-WORKSPACE-API.md), [scaffold](docs/evidence/ENG-023B-FRONTEND-SCAFFOLD.md), [data views](docs/evidence/ENG-023C-DATA-VIEWS.md), [V14 real-browser run](docs/evidence/V14-REAL-BROWSER-RUN.md), [header identity](docs/evidence/ENG-023E-HEADER-IDENTITY.md) (ENG-023e, PR #64), [source health view](docs/evidence/ENG-023G-SOURCE-HEALTH-VIEW.md) (ENG-023g); V14 keyboard scope passes, screen reader run blocked; coverage and findings views remain reserved |
| ENG-024 — Retention/hold and export | G3 | Tested-pass | [Retention evidence](docs/evidence/ENG-024-RETENTION-HOLD.md); not a regulatory recordkeeper; no WORM storage |
| ENG-025 — Local operation and recovery | G3 | Tested-pass | [Operability](docs/evidence/ENG-025-OPERABILITY.md), [container launch](docs/evidence/ENG-025B-CONTAINER-LAUNCH.md), [runbook](docs/RUNBOOK.md); V15 blocked only on signed approved artifacts |
| ENG-026 — Release assurance | G3 | Tested-pass (gate open) | [Release assurance](docs/evidence/ENG-026-RELEASE-ASSURANCE.md), [risk review](docs/assurance/RISK-REVIEW.md), [SBOM](docs/assurance/sbom.cdx.json); S08 scans/signing, S10a and independent verification open |
| ENG-027 — First live read-only lab connector | G4 | Planned | G3 acceptance and separate authorized synthetic lab gate |
| ENG-028 — Regulated production readiness | G5 | Planned | Separate scoped approval, operating evidence and independent assessment |
| ENG-029 — AI inventory and control contracts | G1 | Tested-pass | [AI inventory evidence](docs/evidence/ENG-029-AI-INVENTORY.md), [V17 AI framework catalogs](docs/evidence/V17-AI-FRAMEWORK-CATALOGS.md) |
| ENG-030 — Synthetic AI inventory/control fixture | G2 | Tested-pass | [AI fixture and telemetry](docs/evidence/ENG-030-031-AI-FIXTURE-TELEMETRY.md) |
| ENG-031 — AI operation and agent telemetry | G3 | Tested-pass | [AI fixture and telemetry](docs/evidence/ENG-030-031-AI-FIXTURE-TELEMETRY.md); OCSF 1.10 has no AI class (API Activity plus ai_operation profile) |
| ENG-032 — AI assurance registry/workspace | G3 | Tested-pass | [AI assurance API](docs/evidence/ENG-032-AI-ASSURANCE-API.md), [AI and cases UI](docs/evidence/ENG-032B-AI-CASES-UI.md); conformance always not assessed |

### Synthetic extension packages (backlog §2a, maintainer-authorized 2026-12-15)

| Work package | Gate | Status | Evidence or next action |
| --- | --- | --- | --- |
| ENG-033 — Agent, skill and tool registry | G3-ext | Tested-pass | [Registry evidence](docs/evidence/ENG-033-AGENT-REGISTRY.md); execution disabled |
| ENG-034 — Approval and autonomy policy | G3-ext | Tested-pass | [Approval evidence](docs/evidence/ENG-034-APPROVAL-POLICY.md) |
| ENG-035 — Workflow and playbook definitions | G3-ext | Tested-pass | [Workflow evidence](docs/evidence/ENG-035-WORKFLOWS.md); definitions only, no execution |
| ENG-036 — Case and investigation model | G3-ext | Tested-pass | [Cases evidence](docs/evidence/ENG-036-CASES.md), [cases API](docs/evidence/ENG-036B-CASES-API.md) |
| ENG-037 — Tenant context memory | G3-ext | Tested-pass | [Memory evidence](docs/evidence/ENG-037-CONTEXT-MEMORY.md) |
| ENG-038 — ATT&CK coverage and detection assurance | G3-ext | Tested-pass | [Coverage evidence](docs/evidence/ENG-038-ATTACK-COVERAGE.md); Navigator layer not yet loaded in Navigator |
| ENG-039 — Compliance control framework mapping | G3-ext | Tested-pass | [Controls evidence](docs/evidence/ENG-039-COMPLIANCE-CONTROLS.md), [OSCAL export](docs/evidence/ENG-039-OSCAL-EXPORT.md); OSCAL finding-state convention needs maintainer review |
| ENG-040 — Security context graph | G3-ext | Tested-pass | [Graph evidence](docs/evidence/ENG-040-SECURITY-GRAPH.md) |
| ENG-041 — Threat intelligence records | G3-ext | Tested-pass | [Intel evidence](docs/evidence/ENG-041-THREAT-INTEL.md); STIX import not implemented |
| ENG-042 — Management workspace and metrics | G3-ext | Tested-pass | [Metrics evidence](docs/evidence/ENG-042-METRICS.md); Management UI screen is a follow-up |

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
| P0.9 | Implement first synthetic telemetry intelligence vertical slice | Implemented (bounded tested evidence); acceptance pending | Two-tenant synthetic slice from onboarding and collection through OCSF normalization, health, findings, sealed reports, cases, coverage, compliance export and the React workspace; see [DEMO](docs/DEMO.md) and the package table above. Independent acceptance, V14 browser run and S08 release supply-chain items remain. |

## Readiness gates

[G0 readiness](docs/G0-READINESS.md): **conditional go**; the maintainer authorized G1–G3 synthetic work on 2026-12-15. G1–G3 packages have bounded tested evidence, but no gate is passed until independent acceptance and the open release-gate items close. G3 is complete P1; G4 is a separately authorized non-production live adapter; G5 is scoped regulated production. Gate requirements, blockers and evidence are defined in the [validation plan](docs/VALIDATION-PLAN.md).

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
