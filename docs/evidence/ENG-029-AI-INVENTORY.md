# ENG-029: AI inventory and control contracts

**Executed 2026-12-16 UTC | Branch `feature/eng-029-ai-inventory` | Result: tested pass for the bounded synthetic subset below. Not independently reviewed or accepted.**

Traceability: ENG-029; AI-001, AI-002 (register and candidate mapping), AI-004, AI-005 (policy portion), AI-020; V16, V17, V19; A01-A04; REG-01/04/06; S01. G1-G3 synthetic work authorized by the maintainer. No model, provider, tool execution or live data.

## What was built

- `cdos.ai_assurance.inventory`: typed, versioned declarations for AI systems, use cases, providers, models, memory/retrieval stores and evaluations. Each declaration has an owner, purpose, data classes, risk tier, lifecycle, an inventory state (`declared` / `unknown` / `shadow`) and kind-specific closed attributes. Missing owner/purpose/data classes and an unassessed risk tier are derived as explicit unknowns; other unknowns (model revision, training data, region and similar) may be declared. Relations are allowed only for listed kind pairs.
- `cdos.ai_assurance.service.AIInventoryService`:
  - `register` and `update(expected_version=)`, which adds a new immutable version;
  - `get(version=)`, `history` and `list(kind=)`;
  - `snapshot`.

  Every call goes through the policy engine (resource type `ai_inventory`; tenant admin may write, analyst may read) and protected audit. The tenant comes only from the principal. Another tenant's asset reads as not found. Agent and tool references reuse the ENG-033 registry (`unresolved_use_case_references`), so unknown or out-of-scope agents and tools are rejected. `model_requested=True` is denied by the existing policy interface (`model_execution_disabled`) and audited (A04).
- Evidence minimization (AI-004): prompt, output, secret, credential and reasoning key names are rejected at any depth with `sensitive_field_rejected`. Attributes are closed typed fields. Snapshots are sealed through ENG-008 as `ai_inventory_snapshot` and carry IDs, states, labels and digests only, with no purpose text. A snapshot reads at most 50 current versions and adds assets until the next one would push the canonical JSON past the ENG-008 16,384-byte cap. Assets that did not fit are counted in `omitted_for_size_count`; `more_available` and `truncated` are set; counts describe included assets only.
- Migration `20261216_0008_ai_inventory` (chains to `20261216_0007`) adds the tables `ai_asset`, `ai_asset_version` and `ai_asset_relation` with these protections:
  - forced RLS;
  - composite tenant foreign keys, so relations cannot reference another tenant;
  - append-only triggers on versions and relations; relation rows can only be inserted by the transaction that created their version (BEFORE INSERT guard comparing the version row's `xmin` with the current transaction ID), so a committed version cannot gain relations;
  - a head pointer that may only advance by one;
  - checks for explicit unknowns, `declared` requiring an owner, and forbidden attribute keys.

  The runtime role has SELECT and INSERT, plus UPDATE on the head pointer columns only. The audit role has no access.
- `cdos.ai_assurance.frameworks`: a metadata-only framework register (SHA-256 pinned) and a candidate evidence-to-framework mapping (9 entries, 11 identifiers). The mapping reuses the ENG-039 review lifecycle and denies self-review. Mappings to draft, link-only, unknown or unpinned frameworks, or to identifiers that fail the pattern, are rejected. `assess_ai_framework_evidence` reports `evidence_present` / `evidence_missing` / `not_assessed` per identifier with the ENG-039 disclaimer. It produces no score and no conformance status, and candidate mappings are not eligible unless explicitly allowed.

## Framework register (metadata only, retrieved 2026-12-15)

| ID | Edition | Status | Released | Handling | Official URL |
| --- | --- | --- | --- | --- | --- |
| nist-ai-rmf | 1.0 (NIST AI 100-1) | final | 2023-01-26 | metadata only | https://www.nist.gov/itl/ai-risk-management-framework |
| nist-ai-rmf-2-draft | 2.0-draft | draft | 2026-12-09 | metadata only, not mappable | https://www.nist.gov/itl/ai-risk-management-framework |
| nist-ai-600-1 | NIST AI 600-1 | final | 2024-07-26 | metadata only | https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence |
| mitre-atlas | atlas-data v2026.11 | community | 2026-11-27 | metadata only | https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11 |
| owasp-llm-top10 | 2026 | community | 2026-09-01 | metadata only | https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ |
| owasp-agentic-top10 | 2026 | community | 2025-12-09 | metadata only | https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ |
| iso-iec-42001 | 2023 | final | 2023-12-18 | link only | https://www.iso.org/standard/42001 |

Sources checked:
- NIST AI RMF page: 1.0 is published, and a draft 2.0 update was posted on 2026-12-09 with comments due by 2027-02-08. The page announces it as "SI RMF 2.0", so the title needs reviewer confirmation.
- NIST AI 600-1 publication page: published 2024-07-26.
- GitHub release v2026.11: 16 tactics, 137 techniques, 98 sub-techniques and 44 mitigations.
- OWASP release announcements: https://genai.owasp.org/2026/09/01/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/ and https://genai.owasp.org/2025/12/09/owasp-genai-security-project-releases-top-10-risks-and-mitigations-for-agentic-ai-security/.

**Needs reviewer confirmation:** the OWASP identifier formats (`LLMnn:2026`, `ASInn`), the ISO/IEC 42001 release date, and the existence of each mapped identifier beyond its pattern. No framework text is stored. ISO text is controlled by ISO and is linked only.

## Verification

- Pinned image `postgres:16.16-bookworm@sha256:cd0e9518…` on 127.0.0.1:5551. Preflight passed, then provisioning, `alembic upgrade head` (0001→0008), downgrade 0008→0007 and upgrade again. `alembic heads` shows a single head, 0008.
- `uv run --frozen ruff check .` and `uv run --frozen mypy src` pass. The full `uv run --frozen pytest -q -rs` with integration enabled gave 907 passed and 0 skipped (68 ENG-029 tests). This includes the PR #25 review fixes: a runtime-role relation insert into an older committed version is rejected, and a snapshot of 20 use cases with 20 relations each stays under the cap and is marked truncated. Manifests: `evidence/manifests/{A01,A02,A03,A04,V17}-eng029-pass.json`.
- New tests: `tests/test_ai_inventory.py` (unit) and `tests/integration/test_ai_inventory_db.py` (PostgreSQL).

## Limitations

- Local run on Python 3.13.9 (the pin is 3.13.18); hosted CI is authoritative. Independent review has not been performed.
- Synthetic, P1 scope only: no discovery, no model evaluation, no provider due diligence. The register and mapping are candidates. Approval would record review of the mapping, never conformance.
- Free-text `purpose` is bounded to one line of 300 characters and excluded from snapshots, but its content is not scanned.
- The ENG-033 registry is in memory, so registry references are checked when an asset is registered or updated and are not re-checked later.
- Snapshots are bounded to 50 rows read and to the 16 KiB content cap. Truncated snapshots list counts, not the omitted assets.
- The relation guard assumes versions are inserted at the top level of a transaction, not in a savepoint, which is how the service writes them. A savepoint-created version would be refused, failing closed.
