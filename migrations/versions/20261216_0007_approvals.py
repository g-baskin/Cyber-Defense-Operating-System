"""Create append-only approval requests, decisions and single-use consumption (ENG-034).

Revision ID: 20261216_0007
Revises: 20261216_0006
Create Date: 2026-12-16
"""

from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261216_0007"
down_revision: str | None = "20261216_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_TABLES = ("approval_request", "approval_decision", "approval_consumption")
_SHA256 = "~ '^[0-9a-f]{64}$'"
_AUDIT_FUNCTION_SIGNATURE = (
    "cdos_append_approval_audit(uuid, uuid, uuid, uuid, integer, uuid, uuid, uuid, uuid, "
    "text, text, text, text, uuid, text, text, text, timestamptz, text, text)"
)


def _uuid(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=nullable)


def _time(name: str) -> sa.Column[Any]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False)


def upgrade() -> None:
    op.create_table(
        "approval_request",
        _uuid("tenant_id"),
        _uuid("approval_id"),
        sa.Column("requester_kind", sa.String(10), nullable=False),
        _uuid("requester_actor_id"),
        sa.Column("agent_id", sa.String(100), nullable=True),
        sa.Column("agent_version", sa.String(64), nullable=True),
        sa.Column("agent_digest", sa.String(64), nullable=True),
        sa.Column("agent_owner_id", sa.String(200), nullable=True),
        sa.Column("agent_author_id", sa.String(200), nullable=True),
        sa.Column("agent_requires_approval", sa.Boolean(), nullable=False),
        sa.Column("action_class", sa.String(20), nullable=False),
        sa.Column("tool_id", sa.String(100), nullable=False),
        sa.Column("tool_version", sa.String(64), nullable=False),
        sa.Column("tool_digest", sa.String(64), nullable=False),
        sa.Column("target", sa.String(200), nullable=False),
        sa.Column("arguments_hash", sa.String(64), nullable=False),
        sa.Column("evidence_refs", postgresql.ARRAY(sa.String(128)), nullable=False),
        sa.Column("risk_tier", sa.String(20), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("policy_digest", sa.String(64), nullable=False),
        sa.Column("nonce", sa.String(32), nullable=False),
        _time("created_at"),
        _time("expires_at"),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "approval_id", name="pk_approval_request"),
        sa.UniqueConstraint("tenant_id", "nonce", name="uq_approval_request_nonce"),
        sa.CheckConstraint(
            "(requester_kind = 'agent' AND agent_id IS NOT NULL AND agent_version IS NOT NULL "
            "AND agent_digest IS NOT NULL) OR (requester_kind = 'human' AND agent_id IS NULL "
            "AND agent_version IS NULL AND agent_digest IS NULL)",
            name="ck_approval_request_requester",
        ),
        sa.CheckConstraint(
            "NOT agent_requires_approval OR requester_kind = 'agent'",
            name="ck_approval_request_agent_requirement",
        ),
        sa.CheckConstraint(
            "action_class IN ('read', 'enrich', 'notify', 'contain', 'remediate')",
            name="ck_approval_request_action",
        ),
        sa.CheckConstraint(
            "risk_tier IN ('low', 'moderate', 'high', 'critical')", name="ck_approval_request_risk"
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '1 hour'",
            name="ck_approval_request_window",
        ),
        sa.CheckConstraint(
            "cardinality(evidence_refs) BETWEEN 1 AND 20", name="ck_approval_request_evidence"
        ),
        sa.CheckConstraint("policy_version > 0", name="ck_approval_request_policy_version"),
        sa.CheckConstraint(
            f"tool_digest {_SHA256} AND arguments_hash {_SHA256} AND policy_digest {_SHA256} "
            f"AND request_digest {_SHA256} AND nonce ~ '^[0-9a-f]{{32}}$'",
            name="ck_approval_request_hashes",
        ),
    )
    op.create_table(
        "approval_decision",
        _uuid("tenant_id"),
        _uuid("decision_id"),
        _uuid("approval_id"),
        _uuid("approver_actor_id"),
        _uuid("approver_membership_id"),
        sa.Column("approver_roles", postgresql.ARRAY(sa.String(30)), nullable=False),
        sa.Column("verdict", sa.String(10), nullable=False),
        _time("decided_at"),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "decision_id", name="pk_approval_decision"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "approval_id"],
            ["approval_request.tenant_id", "approval_request.approval_id"],
            name="fk_approval_decision_request_tenant",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "approval_id",
            "approver_actor_id",
            "verdict",
            name="uq_approval_decision_approver",
        ),
        sa.CheckConstraint(
            "verdict IN ('approve', 'reject', 'revoke')", name="ck_approval_decision_verdict"
        ),
        sa.CheckConstraint(
            "cardinality(approver_roles) BETWEEN 1 AND 6", name="ck_approval_decision_roles"
        ),
        sa.CheckConstraint(f"request_digest {_SHA256}", name="ck_approval_decision_digest"),
    )
    op.create_table(
        "approval_consumption",
        _uuid("tenant_id"),
        _uuid("approval_id"),
        sa.Column("nonce", sa.String(32), nullable=False),
        _uuid("consumer_actor_id"),
        sa.Column("action_hash", sa.String(64), nullable=False),
        _time("consumed_at"),
        # Single use: at most one consumption per approval and per nonce.
        sa.PrimaryKeyConstraint("tenant_id", "approval_id", name="pk_approval_consumption"),
        sa.UniqueConstraint("tenant_id", "nonce", name="uq_approval_consumption_nonce"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "approval_id"],
            ["approval_request.tenant_id", "approval_request.approval_id"],
            name="fk_approval_consumption_request_tenant",
        ),
        sa.CheckConstraint(f"action_hash {_SHA256}", name="ck_approval_consumption_hash"),
    )

    # Defense in depth: approval records are append-only for every role, including owners.
    op.execute(
        """
        CREATE FUNCTION cdos_approval_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          RAISE EXCEPTION 'approval records are append-only' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_approval_append_only() FROM PUBLIC")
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
            "FOR EACH ROW EXECUTE FUNCTION cdos_approval_append_only()"
        )

    # Transactional approval audit, mirroring the ENG-007 job audit path: one narrow definer
    # function limited to approval (or redacted) records for the transaction's own tenant.
    op.execute(
        "CREATE POLICY audit_event_approval_append ON audit_event FOR INSERT "
        "TO cdos_schema_owner WITH CHECK ("
        f"{_TENANT_EXPRESSION} AND resource_type IN ('approval', 'redacted'))"
    )
    op.execute(
        """
        CREATE FUNCTION cdos_append_approval_audit(
          p_tenant_id uuid, p_event_id uuid, p_actor_id uuid, p_membership_id uuid,
          p_membership_version integer, p_session_id uuid, p_request_id uuid,
          p_decision_id uuid, p_run_id uuid, p_phase text, p_result text, p_operation text,
          p_resource_type text, p_resource_id uuid, p_purpose text, p_policy_version text,
          p_reason text, p_event_at timestamptz, p_classification text, p_record_digest text
        ) RETURNS void
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          IF p_tenant_id IS NULL OR p_tenant_id IS DISTINCT FROM
             NULLIF(current_setting('cdos.tenant_id', true), '')::uuid THEN
            RAISE EXCEPTION 'approval audit tenant scope' USING ERRCODE = '42501';
          END IF;
          IF p_resource_type NOT IN ('approval', 'redacted') THEN
            RAISE EXCEPTION 'approval audit resource scope' USING ERRCODE = '42501';
          END IF;
          IF p_operation NOT IN ('approval_request', 'approval_decide', 'approval_consume',
                                 'read') THEN
            RAISE EXCEPTION 'approval audit operation scope' USING ERRCODE = '42501';
          END IF;
          INSERT INTO public.audit_event (
            tenant_id, event_id, actor_id, membership_id, membership_version, session_id,
            request_id, decision_id, run_id, phase, result, operation, resource_type,
            resource_id, purpose, policy_version, reason, event_at, classification,
            record_digest
          ) VALUES (
            p_tenant_id, p_event_id, p_actor_id, p_membership_id, p_membership_version,
            p_session_id, p_request_id, p_decision_id, p_run_id, p_phase, p_result,
            p_operation, p_resource_type, p_resource_id, p_purpose, p_policy_version,
            p_reason, p_event_at, p_classification, p_record_digest
          );
        END
        $fn$
        """
    )
    op.execute(f"REVOKE ALL ON FUNCTION {_AUDIT_FUNCTION_SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {_AUDIT_FUNCTION_SIGNATURE} TO cdos_runtime")


def downgrade() -> None:
    # Evaluation-only migration reversal; audit rows written for approvals are retained.
    op.execute(f"DROP FUNCTION {_AUDIT_FUNCTION_SIGNATURE}")
    op.execute("DROP POLICY audit_event_approval_append ON audit_event")
    for table in reversed(_TABLES):
        op.drop_table(table)
    op.execute("DROP FUNCTION cdos_approval_append_only()")
