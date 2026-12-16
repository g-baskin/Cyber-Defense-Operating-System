# ENG-033 agent, skill and tool registry verification

**Executed 2026-12-15 UTC | Commit `df69a42d51e3323759d71d78c03a36be7f934649` | Result: tested pass for the bounded contract scope.**

Traceability: ENG-033; AGT-001, AI-005, AI-017 (contract portion); V19 (subset), A04-A06;
AI-T03/T04/T07/T09/T10/T13. Maintainer (g-baskin) authorized this synthetic, model-disabled
extension on 2026-12-15. Independent review has not been performed. This is not acceptance.

## Implemented boundary (`src/cdos/agents/`)

- `models.py`: frozen `ToolDefinition` (input/output schema refs, ENG-006 connector, capability
  version and read-only operation, side-effect class, readable fields, classification ceiling),
  `SkillDefinition` (purpose, required event families and fields, pinned tool refs, evidence
  requirements) and `AgentDefinition` (role, purpose, pinned skill/tool refs, tenant scope, budget,
  approval-required side-effect classes, evidence requirements, risk tier, owner). Each revision is
  sealed with a SHA-256 digest over canonical JSON. P1 agent ceilings: 20 steps and 10 tool calls
  (contract-level values chosen here), 1,000 rows and 2 MiB (ENG-006 ceilings).
- `registry.py`: in-memory append-only `AgentRegistry`; `submit` (draft) -> `validate` ->
  `approve` -> `retire`, one new sealed revision per step; versions cannot be redefined. Approval
  needs a reviewer who is neither author nor owner, and re-runs validation. Registered agent IDs
  can never validate, approve or retire. Publish-time codes: `unknown_capability`,
  `unsupported_operation`, `field_not_in_capability`, `side_effect_not_permitted` (notify, contain,
  remediate), `unknown_tool`, `unknown_skill`, `required_data_unreadable`,
  `skill_tool_not_in_scope`, `budget_exceeds_p1`. `unresolved_use_case_references` links ENG-029
  `AIUseCase` IDs to approved definitions.
- `check.py`: `check_tool_use(registry, ToolUseRequest) -> CapabilityDecision`, deny by default
  with a stable reason and a deterministic `decision_id`. Only the agent's own approved, pinned
  version grants tools; any `delegated_from` chain is denied. Approval-required classes always
  deny (approval records are ENG-034). `execute()` always returns `execution_disabled`.
- `synthetic.py`: one synthetic read-only network capability, three tools, two skills and the
  `telemetry-coverage-reviewer` agent, packaged as unapproved drafts.

Descriptions and purposes are never read by validation or the check.

## Executed checks

Local, `UV_PYTHON=3.13.9`, uv 0.9.13 (pinned 3.13.18 / 0.13.15 not installed; hosted CI is
authoritative). No database needed.

| Command | Result |
| --- | --- |
| `uv run --frozen pytest tests/test_agent_registry.py` | 49 passed |
| `uv run --frozen pytest` | 375 passed, 52 skipped (PostgreSQL integration not configured) |
| `uv run --frozen ruff check .` | pass |
| `uv run --frozen mypy src` | pass (52 files) |

Manifests: `evidence/manifests/A04-eng033-pass.json`, `A05-eng033-pass.json`,
`A06-eng033-pass.json`, `V19-eng033-blocked.json`.

## Limitations

- Contracts only: no persistence/migration, API route or audit write of capability decisions yet.
- No approval records, expiry or stale-approval checks (ENG-034); no workflow composition (ENG-035).
- Inert-content testing covers definition text only, not retrieved or telemetry content.
- AI-017 is limited to versioned manifests and no transitive trust; no peer authentication or
  signed messages exist.
