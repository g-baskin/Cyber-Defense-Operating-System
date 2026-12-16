# ENG-035: workflow and playbook definitions (contracts only)

**Status:** bounded tested pass, local run. Not independently reviewed or accepted. Trace: AGT-003; A04, A05, A06 (contract portion). Maintainer-authorized synthetic extension (2026-12-15). No execution path exists.

## Implemented

- `src/cdos/workflows/models.py`: `WorkflowDefinition` is a typed, versioned DAG with one entry node, sealed with a SHA-256 content digest (node and edge order carry no meaning). Node kinds are closed:
  - `SkillNode`: pinned skill and tool versions, static `ToolArguments`, a declared `ActionClass`, typed input bindings, a timeout and a retry cap. Outputs come from a closed per-operation catalogue, not free-form declarations.
  - `ApprovalGateNode`: a human-approval step bound to one action class.
  - `DecisionNode`: one typed operand and a predicate from a closed set of 8 operators. No expressions, templates or code.
  - Declared trigger: `manual` or `alert_family`, with `synthetic_only` fixed to true. Nothing subscribes or starts runs.
  - P1 contract ceilings (chosen, not measured): 25 nodes, depth 10, fan-out 4, node timeout 30s and 1 retry (the ENG-007 job ceilings), gate wait 3600s (the ENG-034 approval lifetime), runtime 300s. Budgets also reuse the ENG-033 agent ceilings.
- `src/cdos/workflows/validate.py`: `validation_errors(workflow, agent_registry, policy)` is pure and returns stable codes. It rejects:
  - cycles, including loops through decision branches;
  - unknown, duplicate or unreachable nodes, invalid decision branches, and fan-out, node-count or depth above P1;
  - timeouts or retries above P1;
  - unknown or unapproved agent, skill or tool versions, a tool outside its skill, a reference outside the agent's scope, cross-tenant use and arguments that don't match the tool;
  - binding type mismatches, a binding source that does not dominate its consumer, and predicate operand mismatches;
  - anything the tenant policy forbids;
  - a notify, contain or remediate step (or any step the effective policy requires approval for) without a dominating gate of the same action class;
  - a budget above P1, above the agent's budget or below the computed worst case.
- `src/cdos/workflows/registry.py`: `WorkflowRegistry` keeps an append-only draft → validated → approved → retired lifecycle. The approver must be a human who is neither the author nor the owner; agent identities are refused. Validation re-runs at approval against the current tenant policy.
- `src/cdos/workflows/planner.py`: `dry_run(registry, ref, policy, SyntheticInput) -> ExecutionPlan`.
  - It needs an approved workflow and re-validates against the current registry and policy, so a retired tool or a stricter policy blocks the plan.
  - Steps run in a deterministic topological order. Each skill step records its `check_tool_use` decision with cumulative usage, plus its covering gates.
  - The plan lists the approvals needed and reports planned and worst-case budget use.
  - A decision whose operand the input does not supply is `unresolved`, and both branches are planned as conditional.
  - `plan_digest` covers the workflow, agent, tool and policy digests and the input digest. No clock is read; `execution` is always `execution_disabled`.
- `src/cdos/workflows/synthetic.py`: the candidate (draft) `new-source-onboarding-review`, using the ENG-033 synthetic agent, skills and tools. It inventories fields, then either samples and aggregates ports, or passes a notify gate before preparing an owner notice. Nothing is sent.

## Executed checks (local, 2026-12-15/16 UTC)

- `uv run --frozen ruff check .`: pass. `ruff format --check` on the new files: pass.
- `uv run --frozen mypy src`: pass (87 files).
- `uv run --frozen pytest`: 793 passed, 87 skipped. The skips are the PostgreSQL integration tests: URLs not configured in this run. ENG-035 has no database surface.
- `tests/test_workflows.py`: 41 passed. These cover every reachable rejection code, the lifecycle, dry-run determinism (fresh registries, reordered definitions), gate placement, budget accounting, inert description text and an AST scan for any execution surface.

## Limitations

- Synthetic, in-memory and contract only. No tool, model, network or action executes; there is no migration and no persistence of workflows or plans.
- Dry-run plans are not written to the ENG-005 audit service. They are bounded content that passes the ENG-008 `validate_content` check but are not sealed through the evidence service, which needs a job and a database.
- `check_tool_use` decides on the tool's own side-effect class. A step's stricter declared class, such as notify on a read tool, is enforced by the workflow gate check, not by `check_tool_use`.
- The `action_class_underdeclared` check cannot be triggered in P1, because only none and read tools can be approved. It is not tested.
- Worst-case budget is a conservative sum over every branch and every retry.
- Local interpreter and uv deviate from the pins; hosted CI is authoritative. No independent review has been performed.
