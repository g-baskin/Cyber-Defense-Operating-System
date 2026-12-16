# ENG-034: approval and autonomy policy (contracts only)

**Status:** bounded tested pass, local run. Not independently reviewed or accepted. Trace: AGT-004, AI-018 (contract portion), AI-005; A04, A06, V19 (still blocked); S01, S04. Maintainer-authorized synthetic extension (2026-12-15). No execution path exists.

## Implemented

- `src/cdos/approvals/models.py`:
  - `AutonomyPolicy` is immutable and versioned per tenant. Each action class (read, enrich, notify, contain, remediate) is `auto`, `require_approval` or `forbid`.
  - P1 validator: contain and remediate are never `auto`. The P1 default forbids both.
  - `AutonomyPolicyRegistry` is append-only and requires consecutive versions.
  - `ApprovalRequest` is sealed with a SHA-256 digest. It is bound to: the requester (human principal, or principal plus pinned agent ref and digest), action class, tool ref and digest, tenant, target, canonical argument hash, evidence refs, risk tier, policy version and digest, nonce, and an expiry of 1 hour or less.
  - `ApprovalDecision` (approve, reject or revoke) is bound to the request digest. `ApprovalConsumption` is single use.
- `src/cdos/approvals/verify.py`: `verify_approval(request, presented, *, decisions, consumption, policy, now)` is pure and deterministic. It denies:
  - tamper, cross-tenant, and actor/agent-version, action, tool-version, target, argument, nonce or policy mismatches;
  - forbid and auto outcomes;
  - consumed, expired, revoked, rejected and missing approvals;
  - wrong or non-human approver role, self-approval, agent owner or author approval, and a missing second approver for two-person classes (remediate by default).
- **Effective requirement:** the stricter of the agent's own `approval_required_for` (the tool's exact side-effect class) and the tenant policy outcome; forbid beats require_approval, which beats auto. It is applied the same way in `request_approval`, `verify_approval` and `check_tool_use`, and is sealed on the request as `agent_requires_approval`.
- **Current-policy re-check:** `verify_approval` takes the tenant's current policy.
  - Same version as the pin: the digest must match.
  - Newer version: the approval is denied when that policy forbids the action (`forbidden_by_policy`), newly requires a second approver, or has a shorter maximum lifetime (`stale_policy`).
  - Older version: denied.
  - `consume()` and `check_tool_use` both verify against the current policy.
- `src/cdos/agents/check.py`: `check_tool_use(..., autonomy=, approval=)`. When the agent definition or the tenant policy needs approval, a request is allowed only when the presented evidence verifies exactly. The outcome stays `execution_disabled`. Calls without these arguments keep the ENG-033 behaviour.
- `src/cdos/approvals/service.py`: `ApprovalService.request_approval / decide / consume / load`.
  - Identity is revalidated on every call.
  - Requests are server-derived: the tool must be approved and the agent approved, in tenant scope and holding the tool.
  - Writes are append-only, with a per-approval advisory lock. Consumption uses `ON CONFLICT DO NOTHING` on a unique key.
  - Every request, decision, consumption, read and denial goes through `cdos_append_approval_audit` in the same transaction. An audit failure rolls the operation back, and denials stay denied.
- New role `action_approver`. It grants no data operations.

## Migration

`20261216_0007_approvals` adds `approval_request`, `approval_decision` and `approval_consumption`:

- Forced RLS. Runtime gets SELECT and INSERT only, and a trigger rejects UPDATE and DELETE for every role.
- Consumption is unique per approval and per nonce.
- A definer audit function is limited to approval and redacted records for the transaction's own tenant.

It chains to `20261216_0006` (rebased after ENG-008 0005 and ENG-012 0006 merged). Upgrade, downgrade to 0006 and re-upgrade were executed on a fresh pinned container.

## Executed checks (local, 2026-12-16 UTC)

- `uv run --frozen ruff check .`: pass.
- `uv run --frozen mypy src`: pass (80 files).
- `uv run --frozen pytest`: 811 passed, 0 skipped, integration included. This covers 41 unit tests in `tests/test_approvals.py` and 16 tests in `tests/integration/test_approval_persistence.py`.

## Limitations

- Contract only. No tool, action or response executes. Contain and remediate tools cannot be published in P1, so persisted requests are read-class. Two-person approval is unit-tested only.
- Policies live in an in-memory, append-only registry and are not yet persisted. The request stores the policy version and digest.
- Agent capability decisions from `check_tool_use` are not yet audited, so V19 stays blocked.
- Approver roles come from the development identity provider. Enterprise IdP, approver training and UI evidence presentation are out of scope.
- Local interpreter and uv deviate from the pins; hosted CI is authoritative. No independent review has been performed.
