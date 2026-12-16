"""Create the tenant-scoped protected audit append table.

Revision ID: 20261215_0002
Revises: 20261215_0001
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261215_0002"
down_revision = "20261215_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_event",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("membership_version", sa.Integer(), nullable=False),
        sa.Column("session_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("request_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decision_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("phase", sa.String(10), nullable=False),
        sa.Column("result", sa.String(10), nullable=False),
        sa.Column("operation", sa.String(30), nullable=False),
        sa.Column("resource_type", sa.String(30), nullable=False),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("purpose", sa.String(40), nullable=False),
        sa.Column("policy_version", sa.String(30), nullable=False),
        sa.Column("reason", sa.String(40), nullable=False),
        sa.Column("event_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "ingested_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column("classification", sa.String(30), nullable=False),
        sa.Column("record_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "event_id", name="pk_audit_event"),
        sa.UniqueConstraint("tenant_id", "decision_id", "phase", name="uq_audit_decision_phase"),
        sa.CheckConstraint("membership_version > 0", name="ck_audit_membership_version"),
        sa.CheckConstraint(
            "(phase = 'decision' AND result IN ('allowed', 'denied')) OR "
            "(phase = 'outcome' AND result IN ('succeeded', 'failed'))",
            name="ck_audit_phase_result",
        ),
        sa.CheckConstraint(
            "resource_type NOT IN ('redacted', 'unrecognized') OR resource_id IS NULL",
            name="ck_audit_resource_scope",
        ),
        sa.CheckConstraint("classification = 'security_sensitive'", name="ck_audit_classification"),
        sa.CheckConstraint("record_digest ~ '^[0-9a-f]{64}$'", name="ck_audit_digest"),
    )
    op.execute("ALTER TABLE audit_event ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_event FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON audit_event FROM PUBLIC, cdos_runtime, cdos_audit_append")
    op.execute(
        "CREATE POLICY audit_event_tenant_append ON audit_event FOR INSERT TO cdos_audit_append "
        "WITH CHECK (tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid)"
    )
    op.execute("GRANT INSERT ON audit_event TO cdos_audit_append")


def downgrade() -> None:
    # Evaluation-only migration reversal; production retention/deletion is not authorized.
    op.drop_table("audit_event")
