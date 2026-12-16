"""Create tenant-scoped synthetic intel indicators and append-only matches (ENG-041).

Revision ID: 20261216_0015
Revises: 20261216_0014
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0015"
down_revision = "20261216_0014"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_TYPES = "'ip', 'domain', 'sha256', 'url'"
_TABLES = ("intel_indicator", "intel_match")
_FEED_KEY = ("tenant_id", "feed_id", "feed_version", "indicator_id")
_DIGEST_KEY = (*_FEED_KEY, "indicator_digest")


def upgrade() -> None:
    op.create_table(
        "intel_indicator",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("feed_id", sa.String(64), nullable=False),
        sa.Column("feed_version", sa.String(20), nullable=False),
        sa.Column("indicator_id", sa.String(10), nullable=False),
        sa.Column("indicator_digest", sa.String(64), nullable=False),
        sa.Column("feed_revision", sa.Integer(), nullable=False),
        sa.Column("feed_digest", sa.String(64), nullable=False),
        sa.Column("indicator_type", sa.String(10), nullable=False),
        sa.Column("value", sa.String(500), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", postgresql.JSONB(), nullable=False),
        sa.Column("description", sa.String(300), nullable=False),
        sa.Column("recorded_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint(*_FEED_KEY, name="pk_intel_indicator"),
        # Matches pin the exact stored indicator content through this key.
        sa.UniqueConstraint(*_DIGEST_KEY, name="uq_intel_indicator_digest"),
        sa.CheckConstraint(
            "indicator_digest ~ '^[0-9a-f]{64}$'", name="ck_intel_indicator_content_digest"
        ),
        sa.CheckConstraint(f"indicator_type IN ({_TYPES})", name="ck_intel_indicator_type"),
        sa.CheckConstraint("confidence BETWEEN 0 AND 100", name="ck_intel_indicator_confidence"),
        sa.CheckConstraint("valid_until > valid_from", name="ck_intel_indicator_window"),
        sa.CheckConstraint("feed_revision >= 1", name="ck_intel_indicator_revision"),
        sa.CheckConstraint("feed_digest ~ '^[0-9a-f]{64}$'", name="ck_intel_indicator_digest"),
        # Unsourced indicators are rejected at the database too.
        sa.CheckConstraint(
            "jsonb_typeof(source) = 'object' "
            "AND coalesce(length(source->>'name'), 0) >= 3 "
            "AND coalesce(length(source->>'reference'), 0) >= 3 "
            "AND octet_length(source::text) <= 1024",
            name="ck_intel_indicator_source",
        ),
    )
    op.create_index(
        "ix_intel_indicator_value", "intel_indicator", ["tenant_id", "indicator_type", "value"]
    )
    op.create_table(
        "intel_match",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("match_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("record_ref", sa.String(200), nullable=False),
        sa.Column("feed_id", sa.String(64), nullable=False),
        sa.Column("feed_version", sa.String(20), nullable=False),
        sa.Column("indicator_id", sa.String(10), nullable=False),
        sa.Column("indicator_digest", sa.String(64), nullable=False),
        sa.Column("feed_revision", sa.Integer(), nullable=False),
        sa.Column("indicator_type", sa.String(10), nullable=False),
        sa.Column("field_path", sa.String(60), nullable=False),
        sa.Column("base_confidence", sa.Integer(), nullable=False),
        sa.Column("decayed_confidence", sa.Integer(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("summary", sa.String(300), nullable=False),
        sa.Column("recorded_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "match_id", name="pk_intel_match"),
        sa.ForeignKeyConstraint(
            list(_DIGEST_KEY),
            [f"intel_indicator.{c}" for c in _DIGEST_KEY],
            name="fk_intel_match_indicator_tenant",
        ),
        sa.CheckConstraint("kind = 'matched_indicator'", name="ck_intel_match_kind"),
        sa.CheckConstraint(f"indicator_type IN ({_TYPES})", name="ck_intel_match_type"),
        sa.CheckConstraint(
            "base_confidence BETWEEN 0 AND 100 "
            "AND decayed_confidence BETWEEN 0 AND base_confidence",
            name="ck_intel_match_confidence",
        ),
        # Wording guard: a match is an observation, never an incident verdict.
        sa.CheckConstraint(
            "summary !~* '(compromis|confirmed|malicious activity detected)'",
            name="ck_intel_match_wording",
        ),
    )
    op.create_index("ix_intel_match_evaluated", "intel_match", ["tenant_id", "evaluated_at"])

    op.execute(
        """
        CREATE FUNCTION cdos_intel_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          RAISE EXCEPTION 'intel indicators and matches are append-only' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_intel_append_only() FROM PUBLIC")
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
            "FOR EACH ROW EXECUTE FUNCTION cdos_intel_append_only()"
        )


def downgrade() -> None:
    # Evaluation-only reversal; audit rows written for intel operations are retained.
    op.drop_table("intel_match")
    op.drop_table("intel_indicator")
    op.execute("DROP FUNCTION cdos_intel_append_only()")
