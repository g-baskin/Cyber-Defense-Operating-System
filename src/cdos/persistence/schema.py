from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    MetaData,
    String,
    Table,
    UniqueConstraint,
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

audit_event = Table(
    "audit_event",
    metadata,
    Column("tenant_id", UUID(as_uuid=True), primary_key=True),
    Column("event_id", UUID(as_uuid=True), primary_key=True),
    Column("actor_id", UUID(as_uuid=True), nullable=False),
    Column("membership_id", UUID(as_uuid=True), nullable=False),
    Column("membership_version", Integer, nullable=False),
    Column("session_id", UUID(as_uuid=True), nullable=False),
    Column("request_id", UUID(as_uuid=True), nullable=False),
    Column("decision_id", UUID(as_uuid=True), nullable=False),
    Column("run_id", UUID(as_uuid=True), nullable=True),
    Column("phase", String(10), nullable=False),
    Column("result", String(10), nullable=False),
    Column("operation", String(30), nullable=False),
    Column("resource_type", String(30), nullable=False),
    Column("resource_id", UUID(as_uuid=True), nullable=True),
    Column("purpose", String(40), nullable=False),
    Column("policy_version", String(30), nullable=False),
    Column("reason", String(40), nullable=False),
    Column("event_at", DateTime(timezone=True), nullable=False),
    Column("ingested_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("classification", String(30), nullable=False),
    Column("record_digest", String(64), nullable=False),
    UniqueConstraint("tenant_id", "decision_id", "phase", name="uq_audit_decision_phase"),
    CheckConstraint("membership_version > 0", name="ck_audit_membership_version"),
    CheckConstraint(
        "(phase = 'decision' AND result IN ('allowed', 'denied')) OR "
        "(phase = 'outcome' AND result IN ('succeeded', 'failed'))",
        name="ck_audit_phase_result",
    ),
    CheckConstraint(
        "resource_type NOT IN ('redacted', 'unrecognized') OR resource_id IS NULL",
        name="ck_audit_resource_scope",
    ),
    CheckConstraint("classification = 'security_sensitive'", name="ck_audit_classification"),
    CheckConstraint("record_digest ~ '^[0-9a-f]{64}$'", name="ck_audit_digest"),
    implicit_returning=False,
)
