# ENG-040 evidence: security context graph

**Status:** bounded tested pass (automated local), 2026-12-16. Independent review is outstanding; this is not acceptance and makes no compliance, certification or independent-review claim.
**Trace:** KNOW-002, TEL-015 (synthetic portion); S01, S04, S07, S09, S12; REG-01/04/07/09/12. Backlog acceptance: cross-tenant edge denied, provenance required, traversal bounded.

## Implemented

- **Models** (`cdos.graph.models`):
  - Nine node types: asset, identity, source, finding, owner, technique, control, indicator, indicator_match. The last two are reserved for ENG-041.
  - Eight edge types in a closed vocabulary. Each edge type has an endpoint rule (`EDGE_RULES`).
  - Node and edge IDs are uuid5 values derived from tenant, type and content.
  - Provenance is required and validated by kind:
    - `source_record`: `inventory:source|owner:<uuid>[:v<n>]`
    - `evidence_digest`: `sha256:<64 hex>`
    - `catalog_revision`: `<artifact>@<version>#r<n>:<digest>`
  - `connect()` refuses cross-tenant endpoints, disallowed endpoint types and self-loops.
  - Edges state relationships only. For example, `relevant_to_technique` is not a detection claim and `relates_to_control` is not a compliance claim.
- **Builder** (`cdos.graph.builder.build_graph`): derives one tenant's batch from:
  - inventory records (`owns`);
  - findings (`concerns`, `relates_to_control`);
  - detection use cases, linking a source's profile event family to techniques (`relevant_to_technique`);
  - the evidence-control mapping (`relates_to_control`);
  - accepted normalized events (`observes` for observer assets, `appears_in` for actor identities).

  Candidate (unreviewed) use cases and mappings are skipped unless `allow_candidates` is set; their review status is then kept on the node. Quarantined events and invalid observed values contribute nothing. Technique and control nodes are added only when linked. Derivation does not depend on input order.
- **Traversal** (`cdos.graph.traversal`): neighbors and simple paths, with:
  - depth at most 3;
  - at most 200 nodes, 400 edges and 10 paths;
  - deterministic ID ordering;
  - `truncated` set whenever a cap stops expansion.

  A truncated or out-of-bound result is partial and never proves a relationship is absent. There is no free-form query language.
- **Service** (`cdos.graph.service.GraphService`): `record` is one audited mutation per batch, idempotent with `ON CONFLICT DO NOTHING ... RETURNING`. `neighbors` and `paths` are audited reads. A start node in another tenant raises the same `GraphNotFound` as an absent one.
- **Policy and audit:**
  - New resource type `security_graph`: tenant admins create and read; analysts and evidence reviewers read.
  - Added to the protected-audit resource types.
- **API:** `GET /api/v1/graph/neighbors`.
  - Parameters: `node_id`, `depth` (1-3), one optional `edge_type`, `direction`, `max_nodes` (≤200), `max_edges` (≤400).
  - Query parameters are allowlisted; unknown or repeated parameters return 422. Other methods return 405.
  - Responses carry no `tenant_id`. A foreign start node gives the same 404 as an absent one.
  - OpenAPI was regenerated. There are now 26 workspace paths: main's 25 plus this one.
- **Migration** `20261216_0014`, chained to main's head `20261216_0013` with a rebase note:
  - `graph_node` and `graph_edge` with forced RLS;
  - runtime role has SELECT/INSERT only;
  - composite `(tenant_id, node_id)` foreign keys;
  - type, provenance and attribute-size checks;
  - append-only triggers;
  - a `BEFORE INSERT` trigger requiring both endpoints to be nodes of the edge's tenant (23503) and to match the edge rule (23514). The trigger also applies to privileged writers that bypass RLS.

## Executed checks

- `tests/test_graph.py`: 21 unit tests. They cover provenance, cross-tenant handling, endpoint rules, the check that the migration's vocabulary and rules match the model, depth and caps with truncation, paths, and the builder.
- `tests/integration/test_security_graph_db.py`: 6 tests on pinned PostgreSQL 16.16, using the ENG-016 two-tenant slice as data. They cover:
  - derived graph recorded once, then idempotent;
  - tenant-scoped reads and RLS;
  - trigger rejection for the runtime role and the admin role;
  - provenance required by the schema;
  - append-only;
  - bounded traversal with truncation;
  - audit-failure rollback;
  - the API (cross-tenant 404, bounds, 422, 401, 405, audited read).
- Graph unit and integration tests plus `tests/test_workspace_api.py` and `tests/test_api.py`: 59 passed.
- `ruff check .` and `mypy src` pass. Migration upgrade, downgrade to the previous head and re-upgrade succeed.
- **Full suite:** not run locally; CI on the pull request runs it and is authoritative.

Machine-readable records: `evidence/manifests/{S01,S04,S07,S09,S12}-eng040-pass.json`.

## Defects found and fixed during this package (new code only)

- In the provenance CHECK constraint text, SQLAlchemy read `:v` as a bind parameter and rendered it as `NULL`. That rejected every versioned source-record reference. It is now escaped (`\:`), and the integration test covers it.
- `rowcount` was -1 for `ON CONFLICT DO NOTHING` inserts. Inserted rows are now counted with `RETURNING`.
- The graph resource type was missing from the audit allowlist, so graph operations were being recorded as `unrecognized`.

## Limitations and gaps

- No case nodes. ENG-036 cases merged during this work; linking cases is a follow-up.
- Indicator nodes and edges are reserved but unused until ENG-041 (separate PR).
- The use-case library and control mapping are still candidates. Technique and control links appear only when a caller opts in with `allow_candidates`, and they carry `review_status: candidate`.
- Nodes are append-only, so a label or attribute change needs a new node key or a later versioning design.
- Observed identity and asset names are shown to tenant readers without redaction. This is acceptable for synthetic data; real data needs an ENG-008 redaction rule first.
- Python 3.13.9 locally (pin 3.13.18). Development identities only. No independent review.
