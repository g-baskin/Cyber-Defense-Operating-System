"""Create tenant-scoped findings and append-only finding status events (ENG-015).

Revision ID: 20261216_0010
Revises: 20261216_0009
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0010"
down_revision = "20261216_0009"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_KINDS = (
    "'source_not_observed_verified_zero', 'source_observation_unknown', "
    "'field_required_missing', 'time_quality_defect', 'stale_against_cadence', "
    "'coverage_gap', 'ownership_unassigned', 'mapping_candidate_unreviewed'"
)
_STATUSES = "'open', 'accepted_risk', 'resolved', 'not_applicable'"
_TABLES = ("finding", "finding_status_event")


def upgrade() -> None:
    op.create_table(
        "finding",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("kind", sa.String(40), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reference_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content", postgresql.JSONB(), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("recorded_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "finding_id", name="pk_finding"),
        sa.CheckConstraint(f"kind IN ({_KINDS})", name="ck_finding_kind"),
        sa.CheckConstraint("severity IN ('high', 'medium', 'low')", name="ck_finding_severity"),
        sa.CheckConstraint(
            "(source_id IS NULL) = (kind = 'coverage_gap')", name="ck_finding_scope_level"
        ),
        sa.CheckConstraint(
            "window_end > window_start AND window_end - window_start <= interval '31 days' "
            "AND reference_time >= window_end",
            name="ck_finding_window",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(content) = 'object' AND octet_length(content::text) <= 16384 "
            "AND content->>'tenant_id' = tenant_id::text "
            "AND content->>'finding_id' = finding_id::text",
            name="ck_finding_content",
        ),
        sa.CheckConstraint("content_digest ~ '^[0-9a-f]{64}$'", name="ck_finding_digest"),
    )
    op.create_index("ix_finding_window", "finding", ["tenant_id", "window_start", "window_end"])
    op.create_table(
        "finding_status_event",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("from_status", sa.String(20), nullable=False),
        sa.Column("to_status", sa.String(20), nullable=False),
        sa.Column("reason", sa.String(40), nullable=False),
        sa.Column("note", sa.String(200), nullable=True),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        # One event per sequence number: concurrent changes cannot both commit.
        sa.PrimaryKeyConstraint(
            "tenant_id", "finding_id", "sequence", name="pk_finding_status_event"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["finding.tenant_id", "finding.finding_id"],
            name="fk_finding_status_event_finding_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "evidence_id"],
            ["evidence_record.tenant_id", "evidence_record.evidence_id"],
            name="fk_finding_status_event_evidence_tenant",
        ),
        sa.CheckConstraint("sequence >= 1", name="ck_finding_status_event_sequence"),
        sa.CheckConstraint(
            f"from_status IN ({_STATUSES}) AND to_status IN ({_STATUSES}) "
            "AND from_status <> to_status "
            "AND (from_status = 'open' OR to_status = 'open')",
            name="ck_finding_status_event_transition",
        ),
        sa.CheckConstraint(
            "to_status <> 'resolved' OR evidence_id IS NOT NULL",
            name="ck_finding_status_event_resolved_evidence",
        ),
    )

    op.execute(
        """
        CREATE FUNCTION cdos_finding_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          RAISE EXCEPTION 'findings and status events are append-only' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_finding_append_only() FROM PUBLIC")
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
            "FOR EACH ROW EXECUTE FUNCTION cdos_finding_append_only()"
        )


def downgrade() -> None:
    # Evaluation-only reversal; audit rows written for findings are retained.
    op.drop_table("finding_status_event")
    op.drop_table("finding")
    op.execute("DROP FUNCTION cdos_finding_append_only()")
