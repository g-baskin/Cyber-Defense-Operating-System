# CDOS Development Roadmap

**Updated 2026-12-15 | P0.5 requirements draft completed; pending maintainer review | No production code yet.**

## P0 — Foundation

| ID | Deliverable | State | Evidence / next action |
| --- | --- | --- | --- |
| P0.1 | Capability model | Completed | [README](README.md) |
| P0.2 | Separate private research location | Completed | Maintainer's private research, not in public repository |
| P0.3 | Initial comparative research and lessons | Completed | Private only; no external application code copied |
| P0.4 | Independent development guidance | Completed | [AGENTS](AGENTS.md), [CONTRIBUTING](CONTRIBUTING.md) |
| P0.5 | Product requirements + telemetry/vendor knowledge | Draft completed, review pending | [PRD](PRD.md), [Telemetry Knowledge](docs/TELEMETRY-KNOWLEDGE.md), [Vendor Registry](docs/VENDOR-DOCUMENTATION-REGISTRY.md); evaluate self-hosted-first/managed-hybrid recommendation |
| P0.6 | System architecture, stack, trust boundaries and architecture decisions | Next | Choose independently authored contracts, pinned OCSF version, first connector, deployment packaging, evidence and catalog storage, identity and budget controls |
| P0.7 | Engineering backlog and validation plan | Pending | Requirements traceability, task sizing, dependencies, acceptance tests |
| P0.8 | Threat model and security policies | Pending; starts concurrently with architecture | Malicious docs/events, tenant/worker isolation, credential access, egress, query-cost DoS, agent action governance |
| P0.9 | Implement telemetry intelligence baseline | Pending | Begins after approved scope/contracts; delivered through P1 |

## P1 — Telemetry Intelligence MVP
- Versioned vendor source registry/profile lifecycle and official standards ingestion.
- Synthetic reference source and schema-mapped network/authentication/cloud audit fixture candidates.
- Catalog-first and sample-first source onboarding, bounded metadata discovery.
- Expected/configured/accessible/observed/adequate/tested telemetry states, field completeness, time quality and evidence.
- Initial source owner inventory, evidence-backed gaps and report export.
- Self-hosted demo; no mandatory paid service; proposed Splunk read-only adapter and PAN-OS test profile.
- Validation and security gates in PRD; no production deployment claims.

## Subsequent milestones (proposed)
| Phase | Deliverable |
| --- | --- |
| P2 | Connector SDK, federated query plan, enterprise context graph, detection validation, framework evidence and hybrid worker prototype |
| P3 | Governed specialized agents, threat intelligence/hunt, workflows and human-approved response |
| P4 | Expanded exposure and continuous security control assessment, optional managed deployment and contributor ecosystem |
| P5 | Further native storage optionality, enterprise hardening and extension marketplace only after proof and security review |

Maintain explicit status for documented profile vs reviewed mapping vs implemented connector vs verified support. No schedule, budget or production commitments without maintainer decisions. Public requirements never include private comparative analysis or client data.
