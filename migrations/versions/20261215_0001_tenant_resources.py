"""Create tenant-scoped resource foundation.

Revision ID: 20261215_0001
Revises: None
Create Date: 2026-12-15
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261215_0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPRESSION = (
    "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
)


def upgrade() -> None:
    op.create_table(
        "tenant_resource",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("resource_type", sa.String(length=100), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "resource_id", name="pk_tenant_resource"),
        sa.CheckConstraint("length(resource_type) > 0", name="ck_resource_type_not_empty"),
    )
    op.create_table(
        "resource_link",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("link_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("parent_resource_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("relationship", sa.String(length=100), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "link_id", name="pk_resource_link"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "parent_resource_id"],
            ["tenant_resource.tenant_id", "tenant_resource.resource_id"],
            name="fk_resource_link_parent_tenant",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint("length(relationship) > 0", name="ck_relationship_not_empty"),
    )

    for table in ("tenant_resource", "resource_link"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_tenant_isolation ON {table} "
            f"USING ({_TENANT_EXPRESSION}) WITH CHECK ({_TENANT_EXPRESSION})"
        )
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO cdos_runtime")


def downgrade() -> None:
    op.drop_table("resource_link")
    op.drop_table("tenant_resource")
