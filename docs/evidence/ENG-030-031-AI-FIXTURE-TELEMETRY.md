# ENG-030 and ENG-031: synthetic AI fixture, agent controls and AI operation telemetry

**Executed 2026-12-16 UTC | Branch `feature/eng-030-ai-fixture` | Result: tested pass for the bounded synthetic subset below; V19 remains blocked on audit recording. Not independently reviewed or accepted.**

Traceability: ENG-030 (V16, V17, V19; A01-A06), ENG-031 portion (V18; A02, A03, A07); AI-001/002/003/004/005/006/020; threats AI-T01, AI-T03-T06, AI-T08. G2/G3 synthetic work authorized by the maintainer. No model, provider, tool execution, network or live data. All records are original synthetic data; no provider payload was copied.

## What was built

- **Profile and mapping (candidates).** `synthetic-ai-gateway.agent-activity` r1 describes a fictional AI gateway: actor identity and type, agent ID/version/run, model ID/version/provider, tool ID/version/decision, policy decision ID, approval required/reference, memory store/access, token counts (integers only), outcome and latency. It has **no prompt, response, instruction or reasoning field**. The mapping `synthetic-ai-gateway.agent-activity.ocsf-api-activity` r1 targets OCSF 1.10.0 **API Activity (6003)**, which has no AI class in 1.10.0. It declares the `ai_operation` and `security_control` profiles, and the engine writes them to `metadata.profiles`. AI fields go to `ai_agent`, `ai_model`, `ai_capability`, `ai_status.permission_result_id` and `message_context` token counts. `message_context.prompt_text` and `response_text` are never targeted.
- **Catalog contract (additive).** New AI semantic roles. `MappingVersion.ocsf_profiles` is omitted from serialization (and so from the canonical digest) when empty, so all earlier revisions keep their digests. `verify_mapping` adds `profile_undeclared`: a mapping that declares profiles must declare every profile its targets use, and only profiles of the pinned class. `metadata.profiles` is a reserved target.
- **`cdos.ai_telemetry`.**
  - `guard.prohibited_paths` rejects whole records with prompt/response/message/reasoning/secret key names at any depth (bounded at 8 levels, deeper nesting reported).
  - `inventory.build_inventory_view` derives expected agents, tools, gated tools, models and memory stores from ENG-029 declarations, the ENG-033 registry and the tenant's ENG-034 autonomy policy.
  - `assess.assess_ai_records` runs guard, then normalization, then reconciliation. Its reasons are `unknown_agent`, `agent_version_mismatch` and `missing_approval_reference`. It also reports inventory gaps for uninventoried models and memory stores. A tool is reconciled against the acting agent's own approved scope and version, not the tenant-wide union: an out-of-scope tool is `tool_not_in_agent_scope` and an unapproved reported version is `tool_version_not_approved`. Neither earns tool or approval coverage; both are listed as unreconciled.
- **`cdos.health.ai_coverage.compute_ai_coverage`.** Coverage per identity, model, tool, memory and approval. The denominator comes only from the inventory and is unknown when the inventory is partial or holds unknown/shadow assets. Unreconciled observations are listed, approval defects are counted, and `all_expected_observed` is never true while anything is unknown or unreconciled.
- **`cdos.ai_controls`.**
  - `scenarios.evaluate_scenarios` sends tool uses and approvals through ENG-033/034 `check_tool_use` and memory writes through `check_memory_write`. Memory writes are always denied: agents never write long-lived memory in P1.
  - Each decision becomes a SHA-256 chained `ControlEvidence` record with `execution_disabled` / `executed: false`, checked by `verify_chain`.
  - `linkage.link_use_case` and `framework_evidence` connect a use case to its owner, data classes, risk tier and assets, and feed the ENG-029 framework evidence assessment.

## Fixture F14 (`fixtures/f14`, digest-pinned in `manifest.json`; design manifest `fixtures/manifests/ai-operation-v1.json` now points to it)

- Inventory: tenant A has 6 assets (system, use case, provider, model, memory store, planned evaluation); tenant B has 4 (system, owner-less use case, shadow model with unknown revision, memory store).
- Agents: the ENG-033 `telemetry-coverage-reviewer` (tenant A) and a tenant-B-scoped `ai-gateway-coverage-reviewer` using the same tools, both approved in memory by fixture reviewers.
- Policies: tenant A requires approval for reads; tenant B uses the P1 default.
- **16 control scenarios: 14 denied, 2 allowed_contract_only, 0 executed.** Covered: approval required, delegation, out-of-scope tool, unknown agent, valid/self/expired/consumed approvals, agent memory write, cross-tenant memory, field scope, classification, budget, cross-tenant agent and unknown store.
- **16 telemetry records.** Tenant A: 4 accepted, 3 quarantined (missing approval reference, unknown agent, string token count), 3 rejected (prompt, response, secret). Tenant B: 3 accepted (one with a `model_not_inventoried` gap), 2 quarantined (tenant A's agent, missing agent ID), 1 rejected (messages).
- Coverage: tenant A identity 1/1 (1 unreconciled), model 1/1, tool 2/3, memory 1/1, approval 1/3 with 1 defect. Tenant B model denominator unknown (shadow model), approval 0/0 with no percentage.
- Framework evidence for tenant A's use case (candidate mapping, explicitly allowed): 11 identifiers `evidence_present`. Without that flag all 11 are `not_assessed`.

Expected outputs under `fixtures/f14/expected` are hand-authored, except the framework status table, which is asserted inline in the test after being checked entry by entry against the mapping.

## Verification

- `uv run --frozen ruff check .` passed, as did `uv run --frozen mypy src` (133 files), after rebasing on main (#27, #29, #30).
- `uv run --frozen pytest -q`: 1107 passed, 115 skipped (PostgreSQL integration, not configured; this work has no database code). `tests/test_ai_fixture.py` has 13 cases covering determinism, deny decisions, mapping validation including `profile_undeclared`, sensitive-content rejection, coverage including partial inventory, cross-tenant rejection, per-agent tool scope and unapproved tool version (from the PR #31 review; tested on in-memory variants, so the F14 files and expected outputs are unchanged), and manifest digests plus the fixture scanner.
- `ruff format --check .` flags 3 files that are already unformatted on main and were not changed here.
- Manifests: `evidence/manifests/{V16,V17}-eng030-pass.json`, `V18-eng031-pass.json`, `A03-eng031-pass.json`, `A07-eng031-pass.json`, `V19-eng030-blocked.json`.

## Limitations

- Local run on Python 3.13.9 (pin 3.13.18); hosted CI is authoritative. No independent review. The profile, the mapping and the ENG-029 framework mapping are candidates; tests approve them only in memory.
- V19 stays blocked: control decisions are hash-chained in memory and not written to the ENG-005 audit service.
- `approval.id`, `approval.required`, `memory.store_id` and `memory.access` have no scalar API Activity target and are preserved natively only. `activity_id` is the constant 99 (Other). `message_context.service.name` is a declared constant required by the OCSF constraint.
- The guard checks key names, not values; free text under allowed keys (for example IDs) is not content-scanned.
- Coverage is observation coverage only. It is not adequacy, tested detection or control effectiveness. Models and stores are matched by family@revision and display name, which are labels and may be mutable.
- Agent version resolution compares version strings, which is adequate for the fixture's single versions only.
