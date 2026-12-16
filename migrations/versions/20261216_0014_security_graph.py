"""Create the tenant-scoped security context graph (ENG-040).

Revision ID: 20261216_0014
Revises: 20261216_0011
"""

# NOTE: rebase at merge. Revisions 0012 (retention) and 0013 (AI) are in flight in other pull
# requests; when they land first, set ``down_revision`` to the then-current head and keep this
# file's contents.

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0014"
down_revision = "20261216_0011"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
# Mirrors cdos.graph.models (checked by tests/test_graph.py).
NODE_TYPES = (
    "asset",
    "identity",
    "source",
    "finding",
    "owner",
    "technique",
    "control",
    "indicator",
    "indicator_match",
)
EDGE_TYPES = (
    "owns",
    "concerns",
    "observes",
    "appears_in",
    "relevant_to_technique",
    "relates_to_control",
    "matches_indicator",
    "observed_in",
)
# (edge type, from node type, to node type); mirrors cdos.graph.models.EDGE_RULES.
EDGE_RULES = (
    ("appears_in", "identity", "source"),
    ("concerns", "finding", "asset"),
    ("concerns", "finding", "source"),
    ("matches_indicator", "indicator_match", "indicator"),
    ("observed_in", "indicator_match", "source"),
    ("observes", "source", "asset"),
    ("owns", "owner", "asset"),
    ("owns", "owner", "source"),
    ("relates_to_control", "finding", "control"),
    ("relates_to_control", "source", "control"),
    ("relevant_to_technique", "source", "technique"),
)
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_PROVENANCE = (
    "(provenance_kind = 'source_record' AND provenance_ref ~ "
    # "\\:" keeps SQLAlchemy from reading ":v" as a bind parameter in the constraint text.
    f"'^inventory:(source|owner):{_UUID}(\\:v[1-9][0-9]{{0,8}})?$') "
    "OR (provenance_kind = 'evidence_digest' AND provenance_ref ~ '^sha256:[0-9a-f]{64}$') "
    "OR (provenance_kind = 'catalog_revision' AND provenance_ref ~ "
    "'^[a-z0-9][a-z0-9._-]{1,80}@[0-9][0-9a-z.-]{0,30}#r[1-9][0-9]{0,5}:[0-9a-f]{16,64}$')"
)
_TABLES = ("graph_node", "graph_edge")


def _values(items: tuple[str, ...]) -> str:
    return ", ".join(f"'{item}'" for item in items)


def upgrade() -> None:
    op.create_table(
        "graph_node",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("node_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("node_type", sa.String(30), nullable=False),
        sa.Column("node_key", sa.String(200), nullable=False),
        sa.Column("label", sa.String(120), nullable=False),
        sa.Column("attributes", postgresql.JSONB(), nullable=False),
        sa.Column("provenance_kind", sa.String(30), nullable=False),
        sa.Column("provenance_ref", sa.String(200), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "node_id", name="pk_graph_node"),
        sa.UniqueConstraint("tenant_id", "node_type", "node_key", name="uq_graph_node_key"),
        sa.CheckConstraint(f"node_type IN ({_values(NODE_TYPES)})", name="ck_graph_node_type"),
        sa.CheckConstraint(_PROVENANCE, name="ck_graph_node_provenance"),
        sa.CheckConstraint(
            "jsonb_typeof(attributes) = 'object' AND octet_length(attributes::text) <= 4096",
            name="ck_graph_node_attributes",
        ),
    )
    op.create_table(
        "graph_edge",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("edge_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("edge_type", sa.String(40), nullable=False),
        sa.Column("from_node_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("to_node_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("provenance_kind", sa.String(30), nullable=False),
        sa.Column("provenance_ref", sa.String(200), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "edge_id", name="pk_graph_edge"),
        # Composite keys: an endpoint can only be a node of the edge's own tenant.
        sa.ForeignKeyConstraint(
            ["tenant_id", "from_node_id"],
            ["graph_node.tenant_id", "graph_node.node_id"],
            name="fk_graph_edge_from_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "to_node_id"],
            ["graph_node.tenant_id", "graph_node.node_id"],
            name="fk_graph_edge_to_tenant",
        ),
        sa.CheckConstraint(f"edge_type IN ({_values(EDGE_TYPES)})", name="ck_graph_edge_type"),
        sa.CheckConstraint("from_node_id <> to_node_id", name="ck_graph_edge_no_loop"),
        sa.CheckConstraint(_PROVENANCE, name="ck_graph_edge_provenance"),
    )
    op.create_index("ix_graph_edge_from", "graph_edge", ["tenant_id", "from_node_id"])
    op.create_index("ix_graph_edge_to", "graph_edge", ["tenant_id", "to_node_id"])

    rules = ", ".join(f"('{e}', '{f}', '{t}')" for e, f, t in EDGE_RULES)
    # Runs before the foreign keys, also for privileged writers that bypass RLS: both endpoints
    # must exist in the edge's own tenant and match the edge type's endpoint rule.
    op.execute(
        f"""
        CREATE FUNCTION cdos_graph_edge_endpoints() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $fn$
        DECLARE
          v_from text;
          v_to text;
        BEGIN
          SELECT n.node_type INTO v_from FROM graph_node n
            WHERE n.tenant_id = NEW.tenant_id AND n.node_id = NEW.from_node_id;
          SELECT n.node_type INTO v_to FROM graph_node n
            WHERE n.tenant_id = NEW.tenant_id AND n.node_id = NEW.to_node_id;
          IF v_from IS NULL OR v_to IS NULL THEN
            RAISE EXCEPTION 'graph edge endpoint is not a node of the edge tenant'
              USING ERRCODE = '23503';
          END IF;
          IF NOT EXISTS (
            SELECT 1 FROM (VALUES {rules}) AS rule(edge_type, from_type, to_type)
            WHERE rule.edge_type = NEW.edge_type
              AND rule.from_type = v_from AND rule.to_type = v_to
          ) THEN
            RAISE EXCEPTION 'graph edge endpoint types are not allowed for the edge type'
              USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END
        $fn$
        """  # noqa: S608 - only the module's constant EDGE_RULES tuples are interpolated
    )
    op.execute(
        """
        CREATE FUNCTION cdos_graph_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          RAISE EXCEPTION 'graph nodes and edges are append-only' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    for function in ("cdos_graph_edge_endpoints()", "cdos_graph_append_only()"):
        op.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER graph_edge_endpoints BEFORE INSERT ON graph_edge "
        "FOR EACH ROW EXECUTE FUNCTION cdos_graph_edge_endpoints()"
    )
    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_tenant_isolation ON {table} "
            f"USING ({_TENANT_EXPRESSION}) WITH CHECK ({_TENANT_EXPRESSION})"
        )
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC, cdos_audit_append")
        op.execute(f"GRANT SELECT, INSERT ON {table} TO cdos_runtime")
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION cdos_graph_append_only()"
        )


def downgrade() -> None:
    # Evaluation-only reversal; audit rows written for graph operations are retained.
    op.drop_table("graph_edge")
    op.drop_table("graph_node")
    op.execute("DROP FUNCTION cdos_graph_edge_endpoints()")
    op.execute("DROP FUNCTION cdos_graph_append_only()")
