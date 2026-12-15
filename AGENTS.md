# CDOS development instructions

## Scope and provenance

- Build the Cyber Defense Operating System using independently authored CDOS requirements, tests, and architecture.
- Do not copy, translate, port, or mechanically adapt external application source code, prompts, assets, interface designs, or tests. Do not ask another tool or agent to perform a prohibited copy.
- Do not place competitive research, competitor comparisons, third-party source excerpts, or private materials in this public repository, issues, or commit messages.
- Use official specifications for interoperability (including OCSF and applicable public security frameworks). Review licenses and redistribution terms before importing external schemas, datasets, detection content or software dependencies. Record versions, origins, licenses, and attribution obligations.
- If an implementation task depends on unapproved external code, stop that portion and propose an independent design or request maintainer guidance.
- Keep architectural decisions, acceptance criteria and contribution provenance with the project. Do not claim an open standard, licensed dependency, or contributor work as exclusively owned by the maintainer.

## Architecture and safety

- Prefer explicit, vendor-neutral contracts, model-agnostic services, versioned OCSF mappings, reproducible evidence, and synthetic fixtures.
- Distinguish missing or partial telemetry from verified absence, detection configuration from validated detection, and control evidence from compliance certification.
- Enforce identity, tenant isolation, authorization and action limits outside the model. Default to read-only integrations; never bypass controls or initiate disruptive actions without applicable authorization.
- No real customer telemetry, credentials, secrets, restricted documents, or sensitive configuration in source, fixtures, logs or commits.
- Test invalid inputs, unsupported capabilities, partial results, unauthorized operations, cross-tenant access, and failure recovery.
- Document implemented behavior separately from proposed features; verify claims against tests and actual implementation.
- Preserve the approved Apache 2.0 license and existing files. Do not change licensing or delete repositories.

## Regulated assurance requirements (mandatory)

- Read [regulated enterprise and government assurance requirements](docs/REGULATED-ENTERPRISE-REQUIREMENTS.md) before architecture or code changes; trace applicable REG IDs to design, tests and evidence. Do not postpone core security boundaries until enterprise packaging.
- Default deny cross-tenant access, unauthorized egress and unauthorized tool execution. Policy enforcement and human approval must not depend on an AI model; agents cannot approve themselves. No live regulated customer workloads in the synthetic read-only MVP.
- Treat telemetry, prompts, embeddings, retrieved documentation and model outputs as potentially sensitive/untrusted. Enforce approved retention, classification, minimization, evidence integrity and record scope. Do not expose restricted data or private assessment artifacts in the public repository.
- Record versioned authoritative source references, applicability, control owners, tests and evidence; never mark mapped controls as verified without a test. Require scoped independent review where applicable; do not claim FINRA, SOC 2, FedRAMP, FIPS or government approval based on design intent or provider credentials.
- Require secure SDLC, review gates, dependency provenance, SBOM, signed release evidence and vulnerability remediation before applicable release gates. Document exceptions and unresolved limitations; do not bypass requirements for demo convenience.

## Workflow

1. Start with the README, approved requirements and [P0.6 architecture](docs/ARCHITECTURE.md). Proposed ADRs require maintainer review; do not invent upstream versions, dependencies or security guarantees. Identify a small, testable scope.
2. Propose a design with a clear data contract, trust boundary and failure semantics.
3. Implement original source and synthetic tests; do not use externally reviewed source as an implementation prompt.
4. Run available tests and document limitations. Review dependencies and provenance.
5. Keep commits focused and describe verified changes, not speculative capabilities.
