from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    MetaData,
    String,
    Table,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

metadata = MetaData()

tenant_resource = Table(
    "tenant_resource",
    metadata,
    Column("tenant_id", UUID(as_uuid=True), primary_key=True),
    Column("resource_id", UUID(as_uuid=True), primary_key=True),
    Column("resource_type", String(100), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    CheckConstraint("length(resource_type) > 0", name="ck_resource_type_not_empty"),
)

resource_link = Table(
    "resource_link",
    metadata,
    Column("tenant_id", UUID(as_uuid=True), primary_key=True),
    Column("link_id", UUID(as_uuid=True), primary_key=True),
    Column("parent_resource_id", UUID(as_uuid=True), nullable=False),
    Column("relationship", String(100), nullable=False),
    ForeignKeyConstraint(
        ["tenant_id", "parent_resource_id"],
        ["tenant_resource.tenant_id", "tenant_resource.resource_id"],
        name="fk_resource_link_parent_tenant",
        ondelete="CASCADE",
    ),
    CheckConstraint("length(relationship) > 0", name="ck_relationship_not_empty"),
)
