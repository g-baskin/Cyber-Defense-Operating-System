# CDOS Development Roadmap

**Updated 2026-12-16 UTC | P0.5–P0.8 design baseline; G0 conditional go through ENG-005 protected read-only audit | No production-ready release.**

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
| P0.9 | Implement first synthetic telemetry intelligence vertical slice | In progress: G1 through ENG-005 tested read-only boundary | Scaffold, PostgreSQL tenant isolation, development identity/authorization, protected audit, model-disabled AI contract, locks and SBOM; 62 tests passed in hosted CI run 10. Next: ENG-006 connector/query contracts. Durable jobs, evidence, actual exports, normalization and G2 remain open. [Scaffold verification](docs/evidence/G1-SCAFFOLD-VERIFICATION.md); [database verification](docs/evidence/ENG-003-DATABASE-ISOLATION.md); [identity verification](docs/evidence/ENG-004-IDENTITY-AUTHORIZATION.md); [audit verification](docs/evidence/ENG-005-PROTECTED-AUDIT.md). |

## Readiness gates

[G0 readiness](docs/G0-READINESS.md): **conditional go** through the tested ENG-005 protected read-only audit boundary and the model-disabled contract subset of ENG-029. G1 secure foundation is not complete and G2 is not authorized. G3 is complete P1; G4 is a separately authorized non-production live adapter; G5 is scoped regulated production. Gate requirements, blockers and evidence are defined in the [validation plan](docs/VALIDATION-PLAN.md).

## P1 — Telemetry Intelligence MVP
- Versioned vendor source registry/profile lifecycle and official standards ingestion.
- Synthetic reference source and schema-mapped network/authentication/cloud audit plus AI operation/agent activity fixture candidates.
- Catalog-first and sample-first source onboarding, bounded metadata discovery.
- Expected/configured/accessible/observed/adequate/tested telemetry states, field completeness, time quality and evidence.
- Initial source owner inventory, evidence-backed gaps and report export.
- Self-hosted demo; no mandatory paid service; proposed Splunk read-only adapter and PAN-OS test profile.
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
