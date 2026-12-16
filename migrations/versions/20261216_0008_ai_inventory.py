"""Create the tenant-scoped, versioned AI inventory (ENG-029).

Revision ID: 20261216_0008
Revises: 20261216_0007
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0008"
down_revision = "20261216_0007"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_KINDS = "'ai_system', 'use_case', 'provider', 'model', 'memory_store', 'evaluation'"
# Defense in depth for AI-004; the authoritative check is cdos.ai_assurance.inventory.
_FORBIDDEN_KEYS = (
    "'prompt','prompts','raw_prompt','system_prompt','user_prompt','instructions','messages',"
    "'input_text','output','outputs','output_text','completion','response_text','model_output',"
    "'chain_of_thought','reasoning','reasoning_trace','thoughts','scratchpad','secret','secrets',"
    "'api_key','password','token','access_token','credential','credentials','private_key',"
    "'connection_string'"
)


def _uuid(name: str, *, nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=nullable)


def _labels(name: str) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(name, postgresql.ARRAY(sa.String(200)), nullable=False)


def upgrade() -> None:
    op.create_table(
        "ai_asset",
        _uuid("tenant_id"),
        _uuid("asset_id"),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "asset_id", name="pk_ai_asset"),
        sa.CheckConstraint(f"kind IN ({_KINDS})", name="ck_ai_asset_kind"),
        sa.CheckConstraint("current_version >= 1", name="ck_ai_asset_version"),
    )
    op.create_table(
        "ai_asset_version",
        _uuid("tenant_id"),
        _uuid("asset_id"),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("inventory_state", sa.String(20), nullable=False),
        sa.Column("owner_ref", sa.String(100), nullable=True),
        sa.Column("purpose", sa.String(300), nullable=True),
        _labels("data_classes"),
        sa.Column("risk_tier", sa.String(20), nullable=False),
        sa.Column("lifecycle", sa.String(20), nullable=False),
        _labels("unknowns"),
        sa.Column("attributes", postgresql.JSONB(), nullable=False),
        _labels("agent_definition_ids"),
        _labels("tool_definition_ids"),
        _uuid("recorded_by"),
        _uuid("request_id"),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "asset_id", "version", name="pk_ai_asset_version"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["ai_asset.tenant_id", "ai_asset.asset_id"],
            name="fk_ai_asset_version_asset_tenant",
        ),
        sa.CheckConstraint(f"kind IN ({_KINDS})", name="ck_ai_asset_version_kind"),
        sa.CheckConstraint("version >= 1", name="ck_ai_asset_version_number"),
        sa.CheckConstraint(
            "inventory_state IN ('declared', 'unknown', 'shadow')",
            name="ck_ai_asset_version_state",
        ),
        sa.CheckConstraint(
            "inventory_state <> 'declared' OR owner_ref IS NOT NULL",
            name="ck_ai_asset_version_declared_owner",
        ),
        sa.CheckConstraint(
            "risk_tier IN ('not_assessed', 'low', 'moderate', 'high')",
            name="ck_ai_asset_version_risk",
        ),
        sa.CheckConstraint(
            "lifecycle IN ('proposed', 'evaluation', 'active', 'suspended', 'retired', 'unknown')",
            name="ck_ai_asset_version_lifecycle",
        ),
        sa.CheckConstraint(
            "(owner_ref IS NOT NULL OR 'owner' = ANY(unknowns)) AND "
            "(purpose IS NOT NULL OR 'purpose' = ANY(unknowns)) AND "
            "(cardinality(data_classes) > 0 OR 'data_classes' = ANY(unknowns)) AND "
            "(risk_tier <> 'not_assessed' OR 'risk_tier' = ANY(unknowns))",
            name="ck_ai_asset_version_explicit_unknowns",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(attributes) = 'object' AND octet_length(attributes::text) <= 4096 "
            f"AND attributes->>'kind' = kind AND NOT (attributes ?| ARRAY[{_FORBIDDEN_KEYS}])",
            name="ck_ai_asset_version_attributes",
        ),
        sa.CheckConstraint(
            "cardinality(agent_definition_ids) <= 20 AND cardinality(tool_definition_ids) <= 20",
            name="ck_ai_asset_version_references",
        ),
        sa.CheckConstraint("content_digest ~ '^[0-9a-f]{64}$'", name="ck_ai_asset_version_digest"),
    )
    op.create_table(
        "ai_asset_relation",
        _uuid("tenant_id"),
        _uuid("asset_id"),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("relation", sa.String(20), nullable=False),
        _uuid("target_asset_id"),
        sa.PrimaryKeyConstraint(
            "tenant_id",
            "asset_id",
            "version",
            "relation",
            "target_asset_id",
            name="pk_ai_asset_relation",
        ),
        # Composite keys: a relation can only reference same-tenant rows.
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id", "version"],
            ["ai_asset_version.tenant_id", "ai_asset_version.asset_id", "ai_asset_version.version"],
            name="fk_ai_asset_relation_version_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "target_asset_id"],
            ["ai_asset.tenant_id", "ai_asset.asset_id"],
            name="fk_ai_asset_relation_target_tenant",
        ),
        sa.CheckConstraint(
            "relation IN ('part_of', 'uses_model', 'uses_provider', 'provided_by', "
            "'uses_memory', 'evaluates')",
            name="ck_ai_asset_relation_type",
        ),
        sa.CheckConstraint("asset_id <> target_asset_id", name="ck_ai_asset_relation_self"),
    )
    op.create_index("ix_ai_asset_kind", "ai_asset", ["tenant_id", "kind", "asset_id"])

    for table in ("ai_asset", "ai_asset_version", "ai_asset_relation"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_tenant_isolation ON {table} "
            f"USING ({_TENANT_EXPRESSION}) WITH CHECK ({_TENANT_EXPRESSION})"
        )
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC, cdos_audit_append")
    # Versions and relations are append-only; the head row may only advance its pointer.
    op.execute(
        "GRANT SELECT, INSERT ON ai_asset, ai_asset_version, ai_asset_relation TO cdos_runtime"
    )
    op.execute("GRANT UPDATE (current_version, updated_at) ON ai_asset TO cdos_runtime")

    op.execute(
        """
        CREATE FUNCTION cdos_ai_asset_version_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          prior integer;
          head_kind text;
        BEGIN
          IF TG_OP IN ('UPDATE', 'DELETE') THEN
            RAISE EXCEPTION 'AI inventory versions are immutable' USING ERRCODE = '42501';
          END IF;
          SELECT max(version) INTO prior FROM public.ai_asset_version
           WHERE tenant_id = NEW.tenant_id AND asset_id = NEW.asset_id;
          SELECT kind INTO head_kind FROM public.ai_asset
           WHERE tenant_id = NEW.tenant_id AND asset_id = NEW.asset_id;
          IF NEW.version <> coalesce(prior, 0) + 1 OR NEW.kind IS DISTINCT FROM head_kind THEN
            RAISE EXCEPTION 'invalid AI inventory version chain' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    op.execute(
        """
        CREATE FUNCTION cdos_ai_immutable_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          created_by text;
        BEGIN
          IF TG_OP = 'INSERT' THEN
            -- Relations belong to exactly one version and may only be written by the
            -- transaction that created that version (its xmin is the current top-level
            -- transaction ID, compared modulo 2^32). Committed versions stay closed.
            SELECT xmin::text INTO created_by FROM public.ai_asset_version
             WHERE tenant_id = NEW.tenant_id AND asset_id = NEW.asset_id
               AND version = NEW.version;
            IF created_by IS NULL OR created_by
               <> (pg_current_xact_id()::text::bigint % 4294967296)::text THEN
              RAISE EXCEPTION 'relations can only be added with a new version'
                USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
          END IF;
          RAISE EXCEPTION 'AI inventory relations are immutable' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    op.execute(
        """
        CREATE FUNCTION cdos_ai_asset_head_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          IF TG_OP = 'DELETE' OR NEW.kind IS DISTINCT FROM OLD.kind
             OR NEW.current_version <> OLD.current_version + 1 THEN
            RAISE EXCEPTION 'AI asset head may only advance by one version' USING ERRCODE = '42501';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    for function in (
        "cdos_ai_asset_version_guard()",
        "cdos_ai_immutable_guard()",
        "cdos_ai_asset_head_guard()",
    ):
        op.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER ai_asset_version_guard BEFORE INSERT OR UPDATE OR DELETE "
        "ON ai_asset_version FOR EACH ROW EXECUTE FUNCTION cdos_ai_asset_version_guard()"
    )
    op.execute(
        "CREATE TRIGGER ai_asset_relation_guard BEFORE INSERT OR UPDATE OR DELETE "
        "ON ai_asset_relation FOR EACH ROW EXECUTE FUNCTION cdos_ai_immutable_guard()"
    )
    op.execute(
        "CREATE TRIGGER ai_asset_head_guard BEFORE UPDATE OR DELETE "
        "ON ai_asset FOR EACH ROW EXECUTE FUNCTION cdos_ai_asset_head_guard()"
    )


def downgrade() -> None:
    # Evaluation-only migration reversal; production retention/deletion is not authorized.
    op.drop_table("ai_asset_relation")
    op.drop_table("ai_asset_version")
    op.drop_index("ix_ai_asset_kind", table_name="ai_asset")
    op.drop_table("ai_asset")
    op.execute("DROP FUNCTION cdos_ai_asset_version_guard()")
    op.execute("DROP FUNCTION cdos_ai_immutable_guard()")
    op.execute("DROP FUNCTION cdos_ai_asset_head_guard()")
