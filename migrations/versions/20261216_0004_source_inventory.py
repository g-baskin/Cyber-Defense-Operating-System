"""Create the catalog-first, tenant-scoped source inventory (ENG-011).

Revision ID: 20261216_0004
Revises: 20261215_0002
Create Date: 2026-12-16
"""

from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261216_0004"
# NOTE: rebased onto 20261216_0003 at merge
down_revision: str | None = "20261215_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
# Runtime privileges per table: owners and history are append-only for the runtime role;
# no table grants DELETE, TRUNCATE, REFERENCES or TRIGGER.
_RUNTIME_GRANTS = {
    "source_owner": "SELECT, INSERT",
    "source_instance": "SELECT, INSERT, UPDATE",
    "source_owner_history": "SELECT, INSERT",
}


def _uuid(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=nullable)


def _time(name: str) -> sa.Column[Any]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False)


def upgrade() -> None:
    op.create_table(
        "source_owner",
        _uuid("tenant_id"),
        _uuid("owner_id"),
        sa.Column("owner_label", sa.String(100), nullable=False),
        _time("created_at"),
        sa.PrimaryKeyConstraint("tenant_id", "owner_id", name="pk_source_owner"),
        sa.UniqueConstraint("tenant_id", "owner_label", name="uq_source_owner_label"),
        sa.CheckConstraint(
            "owner_label ~ '^[a-z0-9][a-z0-9_.:-]{0,99}$'", name="ck_source_owner_label"
        ),
    )
    op.create_table(
        "source_instance",
        _uuid("tenant_id"),
        _uuid("source_id"),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("display_name_key", sa.String(120), nullable=False),
        sa.Column("connector_id", sa.String(100), nullable=False),
        sa.Column("capability_version", sa.String(64), nullable=False),
        sa.Column("profile_id", sa.String(100), nullable=False),
        sa.Column("profile_revision", sa.Integer(), nullable=False),
        sa.Column("environment", sa.String(40), nullable=False),
        sa.Column("source_format", sa.String(20), nullable=False),
        sa.Column("origin", sa.String(20), nullable=False),
        sa.Column("discovery_key", sa.String(100), nullable=True),
        sa.Column("eligibility", sa.String(20), nullable=False),
        sa.Column("eligibility_reason", sa.String(40), nullable=False),
        sa.Column("owner_status", sa.String(20), nullable=False),
        _uuid("owner_id", nullable=True),
        sa.Column("resolution", sa.String(30), nullable=False),
        sa.Column("resolution_evidence_ref", sa.String(128), nullable=True),
        sa.Column("row_version", sa.Integer(), nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("tenant_id", "source_id", name="pk_source_instance"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_id"],
            ["source_owner.tenant_id", "source_owner.owner_id"],
            name="fk_source_instance_owner_tenant",
        ),
        sa.UniqueConstraint("tenant_id", "discovery_key", name="uq_source_instance_discovery_key"),
        sa.CheckConstraint("profile_revision > 0", name="ck_source_profile_revision"),
        sa.CheckConstraint("row_version > 0", name="ck_source_row_version"),
        sa.CheckConstraint(
            "source_format IN ('json', 'csv', 'syslog', 'key_value')", name="ck_source_format"
        ),
        sa.CheckConstraint("origin IN ('declared', 'discovered')", name="ck_source_origin"),
        sa.CheckConstraint(
            "(origin = 'discovered') = (discovery_key IS NOT NULL)",
            name="ck_source_discovery_key",
        ),
        sa.CheckConstraint(
            "(eligibility = 'eligible' AND eligibility_reason = 'in_authorized_scope') OR "
            "(eligibility = 'ineligible' AND eligibility_reason IN "
            "('out_of_scope', 'profile_not_applicable')) OR "
            "(eligibility = 'unknown' AND eligibility_reason IN "
            "('awaiting_review', 'identity_unresolved'))",
            name="ck_source_eligibility_reason",
        ),
        sa.CheckConstraint(
            "eligibility <> 'eligible' OR resolution = 'resolved'",
            name="ck_source_eligible_resolved",
        ),
        sa.CheckConstraint(
            "(owner_status = 'assigned' AND owner_id IS NOT NULL) OR "
            "(owner_status = 'unassigned' AND owner_id IS NULL)",
            name="ck_source_owner_status",
        ),
        sa.CheckConstraint(
            "resolution IN ('resolved', 'ambiguous', 'duplicate_candidate', 'unknown')",
            name="ck_source_resolution",
        ),
        sa.CheckConstraint(
            "resolution_evidence_ref IS NULL OR "
            "resolution_evidence_ref ~ '^evidence:[a-z0-9][a-z0-9_.:-]{0,118}$'",
            name="ck_source_evidence_ref",
        ),
    )
    op.create_index(
        "ix_source_instance_name_key", "source_instance", ["tenant_id", "display_name_key"]
    )
    op.create_table(
        "source_owner_history",
        _uuid("tenant_id"),
        _uuid("entry_id"),
        _uuid("source_id"),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(20), nullable=False),
        _uuid("owner_id", nullable=True),
        _uuid("actor_id"),
        _uuid("request_id"),
        _time("recorded_at"),
        sa.PrimaryKeyConstraint("tenant_id", "entry_id", name="pk_source_owner_history"),
        sa.UniqueConstraint("tenant_id", "source_id", "sequence", name="uq_owner_history_sequence"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_id"],
            ["source_instance.tenant_id", "source_instance.source_id"],
            name="fk_owner_history_source_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_id"],
            ["source_owner.tenant_id", "source_owner.owner_id"],
            name="fk_owner_history_owner_tenant",
        ),
        sa.CheckConstraint("sequence > 0", name="ck_owner_history_sequence"),
        sa.CheckConstraint(
            "(action = 'assigned' AND owner_id IS NOT NULL) OR "
            "(action = 'unassigned' AND owner_id IS NULL)",
            name="ck_owner_history_action",
        ),
    )

    for table, privileges in _RUNTIME_GRANTS.items():
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_tenant_isolation ON {table} "
            f"USING ({_TENANT_EXPRESSION}) WITH CHECK ({_TENANT_EXPRESSION})"
        )
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
        op.execute(f"GRANT {privileges} ON {table} TO cdos_runtime")


def downgrade() -> None:
    # Evaluation-only migration reversal; production retention/deletion is not authorized.
    op.drop_table("source_owner_history")
    op.drop_index("ix_source_instance_name_key", table_name="source_instance")
    op.drop_table("source_instance")
    op.drop_table("source_owner")
