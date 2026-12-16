"""Persist human onboarding decisions (sample-first and catalog-first) append-only (ENG-018, V03).

Revision ID: 20261216_0017
Revises: 20261216_0016
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0017"
down_revision = "20261216_0016"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_FORMATS = "('json_object', 'ndjson', 'csv', 'syslog_rfc5424', 'syslog_rfc3164', 'key_value')"


def upgrade() -> None:
    op.create_table(
        "onboarding_decision",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decision_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("path", sa.String(20), nullable=False),
        sa.Column("action", sa.String(10), nullable=False),
        sa.Column("proposal_status", sa.String(30), nullable=False),
        sa.Column("proposed_format", sa.String(20), nullable=True),
        sa.Column("selected_format", sa.String(20), nullable=True),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_row_version", sa.Integer(), nullable=True),
        sa.Column("profile_id", sa.String(200), nullable=True),
        sa.Column("profile_revision", sa.Integer(), nullable=True),
        sa.Column("classifier_version", sa.String(64), nullable=True),
        sa.Column("sample_sha256", sa.String(64), nullable=True),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("decided_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "decision_id", name="pk_onboarding_decision"),
        sa.CheckConstraint(
            "path IN ('sample_first', 'catalog_first')", name="ck_onboarding_decision_path"
        ),
        sa.CheckConstraint(
            "action IN ('confirm', 'override', 'reject')", name="ck_onboarding_decision_action"
        ),
        sa.CheckConstraint(
            f"(proposed_format IS NULL OR proposed_format IN {_FORMATS}) "
            f"AND (selected_format IS NULL OR selected_format IN {_FORMATS})",
            name="ck_onboarding_decision_formats",
        ),
        # A reject never selects a format; confirm and override always do.
        sa.CheckConstraint(
            "(action = 'reject') = (selected_format IS NULL)",
            name="ck_onboarding_decision_selection",
        ),
        sa.CheckConstraint(
            "path = 'sample_first' OR (source_id IS NOT NULL AND source_row_version >= 1 "
            "AND profile_id IS NOT NULL AND profile_revision >= 1 AND action <> 'override')",
            name="ck_onboarding_decision_catalog_pin",
        ),
        sa.CheckConstraint(
            "sample_sha256 IS NULL OR sample_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_onboarding_decision_sample_digest",
        ),
        sa.CheckConstraint(
            "char_length(btrim(reason)) BETWEEN 1 AND 500", name="ck_onboarding_decision_reason"
        ),
    )
    op.execute(
        """
        CREATE FUNCTION cdos_onboarding_decision_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          RAISE EXCEPTION 'onboarding decisions are append-only' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_onboarding_decision_append_only() FROM PUBLIC")
    op.execute("ALTER TABLE onboarding_decision ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE onboarding_decision FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY onboarding_decision_tenant_isolation ON onboarding_decision "
        f"USING ({_TENANT_EXPRESSION}) WITH CHECK ({_TENANT_EXPRESSION})"
    )
    op.execute("REVOKE ALL ON onboarding_decision FROM PUBLIC, cdos_audit_append")
    op.execute("GRANT SELECT, INSERT ON onboarding_decision TO cdos_runtime")
    op.execute(
        "CREATE TRIGGER onboarding_decision_append_only BEFORE UPDATE OR DELETE "
        "ON onboarding_decision FOR EACH ROW "
        "EXECUTE FUNCTION cdos_onboarding_decision_append_only()"
    )


def downgrade() -> None:
    # Evaluation-only reversal; audit rows written for these decisions are retained.
    op.drop_table("onboarding_decision")
    op.execute("DROP FUNCTION cdos_onboarding_decision_append_only()")
