# Cyber Defense Operating System (CDOS)

![CDOS — Cyber Defense Operating System](assets/branding/cdos-readme-banner.png)

[Project icon and visual identity](assets/branding/README.md)

**An open, vendor-neutral foundation for continuous cyber defense.**

CDOS is a community-driven project to unify security telemetry, organizational context, defensive knowledge, detection engineering, and governed AI agents across heterogeneous security environments.

> **Project status: P0.9 / G1 secure foundation, with ENG-005 tested.** The synthetic-only
> backend has bounded, hosted-CI-tested persistence, tenant isolation, development identity,
> protected read-only audit and model-disabled AI contracts. ENG-006 (connector/query contracts)
> is next. G1 is incomplete, G2 is not authorized, and local Compose, durable jobs, evidence,
> adapters, normalization, UI and live model execution are not supported releases.
> See the [current roadmap](ROADMAP.md) and [coding-agent handoff](docs/CLI-HANDOFF.md).

## Regulated enterprise and government readiness

CDOS is being designed for regulated financial institutions, securities firms and government environments. The cross-cutting **Governance, Risk, Compliance and Assurance** capability covers telemetry, detections, agent workflows, control assessment and platform operations. Requirements include customer-controlled data boundaries, least-privilege enterprise identity, verifiable audit evidence, records governance, human approval, secure software supply chain, resilience and machine-readable scoped control evidence.

The [regulated enterprise and government assurance baseline](docs/REGULATED-ENTERPRISE-REQUIREMENTS.md) documents target profiles, authoritative sources, testable requirements and release gates. These are design requirements, not a claim of FINRA approval, SOC 2 attestation, FedRAMP certification or any government authorization. Applicability and assessment depend on the customer, deployment, operating organization and scope.

## AI governance and agent security

CDOS treats AI as both an enterprise technology to defend and a future governed execution capability. The planned foundation inventories AI systems, use cases, providers, models, agents, tools and memory; validates AI telemetry; maps scoped AI assurance evidence; and constrains future CDOS agents with deterministic identity, policy, budgets, approvals and audit outside the model. The core telemetry engine remains functional without AI.

See [AI governance, agent security and AI telemetry baseline](docs/AI-GOVERNANCE.md). P1 uses synthetic AI evidence and model-disabled controls only—no live model/provider or autonomous action.

## Why CDOS?

Security teams operate across fragmented tools, inconsistent event schemas, isolated data stores, incomplete asset inventories, and disconnected control frameworks. Knowing that a data source is connected does not prove that it supports effective detection. A configured rule does not prove that it works.

CDOS is designed to answer three questions with verifiable evidence:

1. What can an organization actually observe?
2. What threats can it reliably detect?
3. Where are its defensive gaps, and what actions would close them?

## Design principles

- **Vendor-neutral:** Integrate existing security tools through documented connector contracts; no required SIEM, cloud, or data store.
- **Data-residency aware:** Query authorized sources where data resides; collect or replicate only when explicitly configured.
- **Standards-first:** Normalize security events with the Open Cybersecurity Schema Framework (OCSF) and preserve native evidence.
- **Model-neutral:** Support interchangeable local and remote AI models with explicit data-handling policies.
- **Evidence-driven:** Trace findings to source events, query scope, collection time, confidence and limitations.
- **Governed automation:** Least privilege, read-only defaults, tenant isolation, approval gates and auditable actions.
- **Extensible:** Versioned connectors, skills, detection content, control mappings and workflow interfaces.
- **Deployment-flexible:** Target self-hosted, cloud, hybrid and isolated environments without assuming all deployments support every connector.

## Planned architecture

```mermaid
flowchart TD
  UI[Security workspace and APIs] --> ORCH[Agent and workflow orchestration]
  ORCH <--> KNOW[Standards and defensive knowledge engine]
  ORCH <--> GRAPH[Enterprise context and evidence graph]
  ORCH --> POLICY[Authorization and approval policy]
  POLICY --> QUERY[Federated query and connector SDK]
  QUERY --> SCHEMA[OCSF mapping and validation]
  QUERY <--> SOURCES[Authorized security tools, APIs and data stores]
  SCHEMA --> GRAPH
  ORCH --> AUDIT[Audit and investigation records]
```

### Core capability areas

| Subsystem | Intended capabilities |
| --- | --- |
| Telemetry coverage engine | Discover available sources, inventory event types, assess freshness and field completeness, identify missing telemetry and track owners. |
| Federated data access | Capability-aware query planning, source-specific adapters, bounded queries, normalization and provenance without mandatory central replication. |
| Defensive knowledge engine | Versioned ingestion of public standards, threat intelligence, advisories, control catalogs and defensive guidance. |
| Enterprise context graph | Relate assets, identities, applications, business owners, vulnerabilities, telemetry and controls with provenance. |
| Detection engineering | Portable detection definitions, applicability checks, test fixtures, coverage mappings and controlled rule promotion. |
| Agentic security workflows | Specialized agents for alert investigation, telemetry assessment, threat hunting, identity, cloud, endpoint, detection and reporting. |
| Governed response | Explicit authorization, scoped tools, approval gates, action verification and recovery planning. |
| Continuous control assessment | Map verified observations to applicable security controls; distinguish evidence from control effectiveness and certification. |

## CDOS capability model

CDOS is designed as a cross-domain cyber defense operating layer, not a replacement for every security product. Each capability can be enabled independently through documented interfaces, with shared context, evidence, identity, policy, and audit services.

| Capability domain | Purpose | Planned CDOS responsibility |
| --- | --- | --- |
| Cyber Asset Attack Surface Management (CAASM) | Asset visibility and ownership | Correlate authorized asset, application, identity, and owner records; identify inventory and telemetry gaps. |
| Security Information and Event Management (SIEM) | Security-event access and analytics | Federated queries, OCSF normalization, telemetry validation, evidence provenance, optional native collection. |
| Security Orchestration, Automation and Response (SOAR) | Repeatable defensive workflows | Policy-scoped actions, approvals, execution records, verification, and recovery planning. |
| Threat Intelligence Platform (TIP) | Threat knowledge and enrichment | Versioned intelligence, indicators, adversary techniques, defensive countermeasures, and source attribution. |
| Continuous Threat Exposure Management (CTEM) | Exposure discovery and prioritization | Relate assets, applicable vulnerabilities, observed exposure, defensive gaps, and validated mitigation evidence. |
| Governance, Risk and Compliance (GRC) | Control assessment and risk evidence | Map observations to applicable control requirements with explicit uncertainty, freshness, and assessment scope. |
| User and Entity Behavior Analytics (UEBA) | Identity and behavioral risk context | Use source-derived baselines, asset context, and corroborating evidence to evaluate unusual activity. |
| Agentic cyber defense | Specialized investigation and coordination | Compose task-specific agents and versioned skills with defined permissions, budgets, evidence requirements, and human escalation. |
| Enterprise security knowledge graph | Shared organizational context | Maintain typed, versioned relationships among assets, identities, services, owners, events, findings, threats, and controls. |

### Shared foundation

- **Universal connector contract:** Declare supported operations, data types, query semantics, access boundaries, and health.
- **Evidence contract:** Preserve the source, native record reference, query scope, normalization version, observation time, and confidence or limitations.
- **Standards knowledge:** Import authorized, versioned standards and intelligence independently of organizational telemetry.
- **Execution governance:** Enforce access policy outside the model, with least privilege, isolation, approved actions, and a durable audit trail.
- **Capability states:** Distinguish unavailable, not configured, not observed, inferred, and independently validated. Do not treat missing evidence as proof of safety.
- **Extensibility:** Support independently developed connectors, agent skills, and workflows through stable public contracts.

The public project will implement its own application architecture and source code. External standards and intentionally selected dependencies may be integrated through their published interfaces after licensing and provenance review; third-party application source is not to be copied or mechanically translated into CDOS.

## Open standards and authoritative knowledge

CDOS intends to support structured, versioned sources, prioritizing machine-readable formats and official publications.

| Resource | Intended use |
| --- | --- |
| [OCSF](https://ocsf.io/) | Canonical security event schema |
| [OpenTelemetry](https://opentelemetry.io/) | Telemetry collection and interoperability |
| [MITRE ATT&CK](https://attack.mitre.org/) | Adversary behavior and technique mapping |
| [MITRE D3FEND](https://d3fend.mitre.org/) | Defensive technique relationships |
| [MITRE CWE](https://cwe.mitre.org/) and [CAPEC](https://capec.mitre.org/) | Weakness and attack-pattern taxonomies |
| [MITRE ATLAS](https://atlas.mitre.org/) | Threats to AI systems |
| [NIST CSF](https://www.nist.gov/cyberframework) | Cybersecurity risk outcomes and posture |
| [NIST CSRC](https://csrc.nist.gov/) | Control catalogs, assessment guidance, incident response and zero trust |
| [NIST OSCAL](https://pages.nist.gov/OSCAL/) | Machine-readable controls, profiles and assessment evidence |
| [NIST NVD](https://nvd.nist.gov/) | Vulnerability intelligence |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploitation and prioritization context |
| [CISA advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | Threat and mitigation guidance |
| [DISA STIGs](https://www.cyber.mil/stigs/downloads) | Applicable secure configuration guidance |
| STIX/TAXII and Sigma | Threat intelligence exchange and portable detection definitions |

Availability, licensing, provenance and permitted redistribution must be reviewed for each external dataset. Standards are not certifications; framework coverage is not a guarantee of compliance.

## Product requirements and telemetry intelligence

The first major capability is an expected-versus-observed telemetry assessment engine, with versioned vendor documentation, native field semantics, and OCSF-based normalization. The proposed first deployment is a self-hosted community evaluation, with a later optional managed control plane/customer-side data plane. No service or connector is production-ready yet.

- [Product requirements — P0.5](PRD.md)
- [Telemetry knowledge and documentation lifecycle](docs/TELEMETRY-KNOWLEDGE.md)
- [Official vendor documentation registry](docs/VENDOR-DOCUMENTATION-REGISTRY.md)
- [P0.6 architecture and proposed technology decisions](docs/ARCHITECTURE.md)
- [P0.7 engineering backlog](docs/ENGINEERING-BACKLOG.md) and [validation plan](docs/VALIDATION-PLAN.md)
- [P0.8 threat model](docs/THREAT-MODEL.md), [security policies](docs/SECURITY-POLICIES.md), and [AI governance baseline](docs/AI-GOVERNANCE.md)
- [G0 implementation readiness](docs/G0-READINESS.md)
- [Development roadmap and current engineering checkpoint](ROADMAP.md)
- [CLI coding-agent handoff and development session workflow](docs/CLI-HANDOFF.md)

## Initial development focus

The first milestone is a read-only, evidence-backed telemetry and detection coverage assessment engine. P0.7 and P0.8 define build tasks, threat scenarios and test criteria. G0 currently grants a conditional go through the tested ENG-005 protected read-only audit boundary. G1 is incomplete. Local unit/API checks alone do not establish database, container, tenant-isolation, regulatory or production readiness.

The current scaffold requires Python 3.13.18 and the pinned `uv.lock`:

```bash
uv sync --locked --all-groups
uv run ruff check .
uv run mypy src
uv run pytest
```

See the [dependency baseline](docs/DEPENDENCY-BASELINE.md), [G1 scaffold verification record](docs/evidence/G1-SCAFFOLD-VERIFICATION.md), [ENG-003 database-isolation evidence](docs/evidence/ENG-003-DATABASE-ISOLATION.md), [ENG-004 identity evidence](docs/evidence/ENG-004-IDENTITY-AUTHORIZATION.md), [ENG-005 protected audit evidence](docs/evidence/ENG-005-PROTECTED-AUDIT.md), and [security policy](SECURITY.md). The hosted suite executes PostgreSQL isolation, development-identity and protected audit tests. The Compose file remains an unverified local evaluation candidate and requires generated, distinct bootstrap, migrator, runtime and audit-role passwords; it must not be treated as a supported deployment.

- [x] Establish the package, deterministic policy boundary and model-disabled AI assurance contract scaffold.
- [x] Establish and test the initial PostgreSQL role, tenant-key, forced-RLS and pool-context boundary in synthetic CI.
- [x] Establish and test development-only identity, membership, expiry, revocation, safe error and deny-default authorization contracts.
- [x] Establish and test the protected read-only audit decision/outcome boundary, separate INSERT-only role, tenant RLS and fail-closed disclosure. Durable job/export integration remains open.
- [ ] Define connector capability contracts and normalized evidence records.
- [ ] Implement schema mapping, versioning and validation for selected OCSF event classes.
- [ ] Build synthetic network, authentication, cloud audit and AI-operation telemetry fixtures plus a reference connector.
- [ ] Inventory configured sources and measure recency, event types and field completeness.
- [ ] Import versioned public defensive knowledge and technique mappings.
- [ ] Identify missing telemetry and unverified detection coverage.
- [ ] Generate reproducible findings with source references and actionable recommendations.
- [ ] Validate access boundaries, auditability and tenant isolation.

Subsequent milestones will extend federated querying, contextual investigations, agent skills, workflow composition, continuous control assessment and authorized defensive response.

## Contributing

CDOS seeks collaboration from security engineers, detection engineers, SOC analysts, platform developers, data engineers, applied AI researchers and technical writers.

Early contribution opportunities include:

- Connector contracts, synthetic fixtures and OCSF mapping tests
- Evidence schemas and telemetry-quality metrics
- Detection coverage methodology and validation datasets
- Machine-readable standards ingestion and provenance
- Threat modeling, isolation and authorization design
- Architecture decisions, documentation and usability

Open an issue to discuss proposals before starting substantial work. Use sanitized or synthetic data; never submit real customer telemetry, credentials, confidential configuration or restricted material. Contributions are welcome under the Apache License 2.0. Discuss substantial changes in an issue first and follow the [contribution guidelines](CONTRIBUTING.md).

## Security and responsible use

CDOS is intended for authorized defensive security operations only. Agents must not bypass access controls or execute disruptive actions without applicable authorization. Security findings should distinguish observed facts, inference, missing evidence and unresolved uncertainty.

This project is independent and is not affiliated with or endorsed by any standards organization or government agency.

## License

CDOS is licensed under the [Apache License 2.0](LICENSE). Third-party code and external content retain their respective licenses.

