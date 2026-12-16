# CLI coding-agent handoff

This guide is tool-neutral: open the CDOS repository in your preferred CLI coding agent and paste the session prompt at the end. No proprietary agent SDK, new framework or special CLI configuration is required.

**Resume from [ROADMAP.md](../ROADMAP.md), not from a remembered chat.** At this handoff G0 is conditional through ENG-005 (protected reads) and the model-disabled contract subset of ENG-029. G1 remains incomplete, ENG-006 is next for scoped intake, and G2 is not authorized. Latest baseline: [CI run 11](https://github.com/g-baskin/Cyber-Defense-Operating-System/actions/runs/49688984330), 62 tests passed at the recorded commit; see the roadmap for subsequent changes.

## 1. Get the repository and verify the environment

For a new clone:

```bash
git clone https://github.com/g-baskin/Cyber-Defense-Operating-System.git
cd Cyber-Defense-Operating-System
git status --short --branch
git log -1 --oneline
```

If using an existing clone, inspect the remote, branch and worktree first. Preserve uncommitted work; fetch and fast-forward the appropriate branch only if clean and authorized. Do not reset, force-push or overwrite someone else's work. Start a focused task branch, for example `eng/006-connector-contracts`, once the task scope is approved.

### Stack already selected and verified for the scaffold

| Component | Current baseline |
| --- | --- |
| Runtime | Python 3.13.18; use `.python-version` |
| Dependency management | uv 0.13.15; `uv.lock`, `requirements.lock`, `pyproject.toml` |
| API and validation | FastAPI 0.168.1, Pydantic 2.14.4, Uvicorn 0.38.0 |
| Persistence | PostgreSQL 16.16, SQLAlchemy 2.0.59, Alembic 1.20.1, psycopg 3.3.10; tenant keys and forced RLS |
| Testing and quality | pytest 9.2.0, Ruff 0.14.14, mypy 1.20.2, pip-audit 2.10.1, CycloneDX BOM 7.6.0 |
| Packaging and CI | Pinned OCI artifact identities; Dockerfile and Compose local evaluation candidates; GitHub Actions regression tests with PostgreSQL |
| Security event model | OCSF 1.10.0 metadata pin; targeted schema import and mapping validation are pending |
| Frontend (G3, not scaffolded) | React/TypeScript candidate; select and lock reviewed versions when authorized |
| AI runtime | None in P1; typed, provider-neutral, model-disabled contracts only |

See [dependency baseline](DEPENDENCY-BASELINE.md) for exact pins, provenance, limitations and image digests. Lockfiles govern installed versions. Do not upgrade, substitute or add dependencies without review. Run the following on the development machine after provisioning the pinned uv version and interpreter from approved artifacts. Dependency acquisition and vulnerability advisory lookups are controlled build-time activity; no runtime external dependencies, runtime downloads or external telemetry calls are allowed.

```bash
uv --version
uv sync --locked --all-groups
uv run python --version
uv lock --check
uv run ruff check .
uv run mypy src
uv run pytest
uv build
uv run pip-audit --skip-editable
```

Verify that Python and uv match the baseline; do not rewrite the pin or locks to make local installation succeed. CI's [workflow](../.github/workflows/ci.yml) is authoritative for provisioning the pinned PostgreSQL integration environment, running the DB migrations and generating the SBOM. With no integration environment, pytest may skip PostgreSQL-specific cases; report passed, failed and skipped counts separately. Never point integration tests at an existing operational database. Use a new synthetic database, generated distinct role passwords kept outside the repository, and loopback-only access. See [database isolation evidence](evidence/ENG-003-DATABASE-ISOLATION.md) and [protected audit evidence](evidence/ENG-005-PROTECTED-AUDIT.md). Local Compose/container/network enforcement remains unverified. The default API is not a supported deployment.

### Where to work

- `src/cdos/`: existing `domain`, `api`, `identity`, `policy`, `persistence`, `audit`, `ai_assurance` package boundaries; add new modules only within the approved task architecture.
- `migrations/`, `scripts/`: reviewed PostgreSQL schema and setup/preflight. Runtime roles may not own or migrate tables.
- `tests/`, `tests/integration/`: deterministic software and PostgreSQL boundary tests.
- `fixtures/manifests/`, `schemas/ocsf/`: original synthetic fixture designs and OCSF artifact metadata, not live telemetry or an imported complete schema.
- `docs/evidence/`, `evidence/manifests/`: narrative and machine-readable scoped test evidence.

## 2. Required reading and authority

Read these before making product changes; follow linked records for the current task's exact requirements.

1. [AGENTS](../AGENTS.md), [README](../README.md), [CONTRIBUTING](../CONTRIBUTING.md), [SECURITY](../SECURITY.md): operating instructions, original development and reporting boundaries.
2. [ROADMAP](../ROADMAP.md), [G0 decision](G0-READINESS.md), [engineering backlog](ENGINEERING-BACKLOG.md): current package status, scope authorization, dependencies and acceptance IDs.
3. [PRD](../PRD.md), [architecture](ARCHITECTURE.md), [dependency baseline](DEPENDENCY-BASELINE.md): approved direction, module contracts, pins, deferred decisions.
4. [Regulated enterprise requirements](REGULATED-ENTERPRISE-REQUIREMENTS.md), [AI governance](AI-GOVERNANCE.md), [threat model](THREAT-MODEL.md), [security policies](SECURITY-POLICIES.md), [validation plan](VALIDATION-PLAN.md): mandatory cross-cutting safety and release gates.
5. [Telemetry knowledge](TELEMETRY-KNOWLEDGE.md), [official vendor documentation registry](VENDOR-DOCUMENTATION-REGISTRY.md), scoped implementation evidence and the affected source/tests.

Roadmap status cannot grant authorization or alter the acceptance criteria. The G0 decision and later gate approvals control the allowed boundary; the backlog and validation plan define the required work. If the documents, code, tests or gate records disagree, record the discrepancy and obtain a decision instead of silently dropping constraints. Work only from original CDOS requirements, approved public specifications and independently authored code and tests. Keep private research and customer materials outside the public repository.

## 3. Next work package: ENG-006

**Scope:** G1 typed, vendor-neutral query and connector contracts only. Trace ENG-006 to V02, V04, S02, S06 and S09, plus applicable identity/audit/REG and threat-policy references. Confirm ENG-004 and ENG-005 boundary evidence and preflight, assign an accountable owner/reviewer and record the maintainer's scoped authorization before coding. The current `ready` status means eligible for this review, not approval of a new execution path.

Required design and test criteria, drawn from architecture and validation plan:

- Typed, immutable capability definitions, connector/source identifiers, supported metadata/sample/aggregate operations, format/field/limit scopes, profile and schema version references; reject unknown or unsupported capability.
- Typed requests with server-derived verified tenant/principal, permitted source/scope, explicit UTC interval, field allowlist, bounded filter AST and budget. No arbitrary query strings, paths, commands, executable templates, runtime module loading or external destinations.
- Enforce paired role–resource–operation grants; test multi-role combinations, source/object/field/time and budget constraints, mismatched tenant, invalid/unverified principal and revoked authority as relevant. Preserve default denial and the ENG-005 audited-read trust boundary. No model-based approval.
- Validate bounded inputs against the current proposed P1 defaults in validation plan §5: explicit UTC interval capped at 31 days, at most 50 fields and 20 predicates, nesting depth 4; at most 1,000 sample rows, 2 MiB returned bytes, and 10-second connector deadline. Define the result contract for budget exhaustion, partial results and cancellations; actual deadline/row/byte enforcement at adapter/worker execution belongs to later packages.
- Distinguish complete, partial, denied, unavailable, invalid, cancelled and failed states, with bounded counts, completion/coverage semantics, paging/limits, safe warnings, query reference and separate source timestamps. Only complete zero matches in an authorized scope/window support the narrow no-matches statement.
- Add original focused contract tests for invalid/reversed/oversized filters and intervals, unsupported/unknown operations and sources, unauthorized scope, request/response validation, explicit zero versus incomplete results. Test applicable decision boundaries without performing data access or external calls. Keep error information minimized and stable.
- Record expected and actual checks using [evidence manifest schema](../evidence/test-manifest.schema.json). Keep later integration/worker/export/adapter subcases blocked or not-run; bounded tests do not satisfy whole V/S groups.

**Not in ENG-006:** live adapters, fixture adapter execution (ENG-012), arbitrary vendor query execution, network access, new HTTP endpoints exposing telemetry, durable job creation (ENG-007), evidence export, normalization, model calls or source-system writes. Do not reuse the protected read guard for callbacks with side effects. If another foundational issue blocks the scoped task, stop the affected work and resolve it explicitly before extending the surface.

## 4. Dependency and gate sequence

Always use the detailed dependency column in the [engineering backlog](ENGINEERING-BACKLOG.md). Numerical order alone is not sufficient:

| Boundary | Next dependency-ordered work |
| --- | --- |
| G0/G1, current | Resolve remaining ENG-001 review, ENG-006 bounded contract review/implementation, ENG-007 jobs with transactional audit, ENG-008 scoped evidence. ENG-009 may proceed once ENG-002–004 prerequisites and scope are satisfied. ENG-010 offline approved catalog requires ENG-001 review and ENG-003–005 boundaries. Complete ENG-029 after ENG-008 and relevant AI preflight. |
| G1 acceptance | Reconcile all G1 packages and applicable V/S/A tests, unresolved risks, local operation and supply-chain/security controls; obtain the required independent review and explicit decision. |
| G2, not authorized | ENG-011–016 network vertical slice in dependency order; ENG-030 only after ENG-009/010/029 and G0-13. G2 approval required before starting. |
| G3, later | ENG-017–026 plus ENG-031/032 synthetic telemetry, detection applicability, UI, AI and release scope. Complete all dependencies and AI work before ENG-026 release acceptance. |
| G4 and G5, future | ENG-027 approved non-production lab adapter; ENG-028 regulated production only after separate scoped decisions and assessments. |

No actual customer data, live vendor connection, real model/provider/tool execution, external runtime egress or source-system writes in P1. FINRA, SOC 2, FedRAMP or government approval is never inferred from a prototype, passing tests or framework mapping.

## 5. Session start checklist

1. Inspect `git status --short --branch`, `git log -1 --oneline`, open changes and the repository's current documentation. Preserve existing work.
2. Read the roadmap/checkpoint and current gate records. Determine the next eligible package from dependencies and actual accepted/tested scope; identify any outstanding approvals or blockers.
3. State the task ID, proposed files, intended change, trust boundary, requirements/threat/policy/test IDs, expected evidence, owner/reviewer, known limitations and definition of ready. Obtain the applicable approval before product implementation.
4. Run baseline checks above or document the exact missing prerequisites. Never hide failing or skipped tests.
5. Make one focused original change in the approved scope, add positive and negative tests, and verify security boundaries. Re-review changed dependencies and source rights.

## Session end and handoff

1. Run the relevant tests and full available regression suite, lint and type checks. Record exact commands, outcomes, pass/fail/skip counts, environment, commit/artifact identity, and limits; obtain or record pending independent review.
2. Add/update scoped evidence in `docs/evidence/` and `evidence/manifests/` when applicable. Unrun and blocked cases do not become pass. Do not copy secrets, raw telemetry or private reasoning into evidence.
3. Update the single current status table and counts in [ROADMAP.md](../ROADMAP.md), including new blockers, dependency-aware next task and CI link when verified. Keep the G0/validation gate records and related requirements consistent if an actual decision or test changes them. A passing test run is not acceptance.
4. Inspect the diff for unrelated changes, provenance/secret risks and weakened controls; keep commits focused and identified by ENG task ID and applicable test references. Do not commit or push without maintainer authorization; never force-push. Where CI evidence arrives after the code commit, record it accurately in the next evidence update rather than predicting success.
5. Summarize implemented scope, actual verification, limitations, remaining decisions, and exact next task for the next session. Stop at the current authorization boundary, even if additional tasks look attractive.

## Copyable coding-agent session prompt

```text
You are continuing the Cyber Defense Operating System (CDOS) repository.
Read and obey AGENTS.md, ROADMAP.md, docs/CLI-HANDOFF.md, and the linked
gate, backlog, architecture, assurance, policy and validation records.
Inspect the worktree, latest commit and current checkpoint first.
Do not redesign the architecture or regenerate existing scaffolding.

Select the next eligible bounded work package using the roadmap and backlog.
The initial handoff points to ENG-006 connector/query contracts, not a live
connector or G2. Reconcile current evidence and gates before acting.
State scope, files, prerequisites, owner/reviewer, trace IDs, risks, and
test plan. Ask for any required missing authorization; do not auto-promote
a gate. Implement only independently authored approved scope; retain
tenant isolation, deterministic authorization, audit and safe result states.
Use synthetic data only. No external provider/model, source writes,
runtime egress, credential capture, or copied third-party application code.

Run and record tests, lint, type checking and applicable evidence.
Do not claim unrun/blocked tests passed or conflate tested with accepted.
Update ROADMAP.md status, counts, next action and evidence references.
Report remaining blockers and exact next task before stopping.
Create a focused commit and push only when the maintainer authorizes it.
```
