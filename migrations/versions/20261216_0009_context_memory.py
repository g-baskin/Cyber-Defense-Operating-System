"""Create append-only tenant context memory versions and reviews (ENG-037).

Revision ID: 20261216_0009
Revises: 20261216_0007
Create Date: 2026-12-16
"""

# NOTE: rebase onto 0008 at merge (another package may add 20261216_0008 in parallel).

from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261216_0009"
down_revision: str | None = "20261216_0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_TABLES = ("context_fact_version", "context_fact_review")
_SHA256 = "~ '^[0-9a-f]{64}$'"
_KINDS = (
    "'approved_service', 'known_benign_pattern', 'asset_criticality', 'business_owner', "
    "'maintenance_window', 'expected_behavior'"
)
_AUDIT_FUNCTION_SIGNATURE = (
    "cdos_append_memory_audit(uuid, uuid, uuid, uuid, integer, uuid, uuid, uuid, uuid, "
    "text, text, text, text, uuid, text, text, text, timestamptz, text, text)"
)


def _uuid(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "context_fact_version",
        _uuid("tenant_id"),
        _uuid("fact_id"),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("value", postgresql.JSONB(), nullable=False),
        sa.Column("scope_refs", postgresql.ARRAY(sa.String(128)), nullable=False),
        sa.Column("provenance_kind", sa.String(30), nullable=False),
        _uuid("author_actor_id", nullable=True),
        sa.Column("case_ref", sa.String(128), nullable=True),
        sa.Column("evidence_refs", postgresql.ARRAY(sa.String(128)), nullable=False),
        _uuid("proposer_actor_id"),
        sa.Column("agent_id", sa.String(100), nullable=True),
        sa.Column("agent_version", sa.String(64), nullable=True),
        sa.Column("description", sa.String(500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "fact_id", "version", name="pk_context_fact_version"),
        sa.CheckConstraint("version BETWEEN 1 AND 10000", name="ck_context_fact_version_number"),
        sa.CheckConstraint(f"kind IN ({_KINDS})", name="ck_context_fact_version_kind"),
        sa.CheckConstraint(
            "jsonb_typeof(value) = 'object' AND value->>'kind' = kind",
            name="ck_context_fact_version_value",
        ),
        sa.CheckConstraint(
            "cardinality(scope_refs) BETWEEN 1 AND 20", name="ck_context_fact_version_scope"
        ),
        sa.CheckConstraint(
            "(provenance_kind = 'human_author' AND author_actor_id = proposer_actor_id "
            "AND case_ref IS NULL AND cardinality(evidence_refs) = 0 AND agent_id IS NULL) OR "
            "(provenance_kind = 'derived_from_verdict' AND author_actor_id IS NULL "
            "AND case_ref IS NOT NULL AND cardinality(evidence_refs) BETWEEN 1 AND 10)",
            name="ck_context_fact_version_provenance",
        ),
        sa.CheckConstraint(
            "(agent_id IS NULL) = (agent_version IS NULL)", name="ck_context_fact_version_agent"
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR (expires_at > created_at "
            "AND expires_at <= created_at + interval '400 days')",
            name="ck_context_fact_version_expiry",
        ),
        sa.CheckConstraint(f"content_digest {_SHA256}", name="ck_context_fact_version_digest"),
    )
    op.create_table(
        "context_fact_review",
        _uuid("tenant_id"),
        _uuid("review_id"),
        _uuid("fact_id"),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("verdict", sa.String(10), nullable=False),
        _uuid("reviewer_actor_id"),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "review_id", name="pk_context_fact_review"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "fact_id", "version"],
            [
                "context_fact_version.tenant_id",
                "context_fact_version.fact_id",
                "context_fact_version.version",
            ],
            name="fk_context_fact_review_version_tenant",
        ),
        sa.UniqueConstraint(
            "tenant_id", "fact_id", "version", "verdict", name="uq_context_fact_review_verdict"
        ),
        sa.CheckConstraint(
            "verdict IN ('approve', 'reject', 'revoke')", name="ck_context_fact_review_verdict"
        ),
        sa.CheckConstraint(f"content_digest {_SHA256}", name="ck_context_fact_review_digest"),
    )
    op.create_index(
        "ix_context_fact_version_kind_scope",
        "context_fact_version",
        ["tenant_id", "kind"],
    )

    op.execute(
        """
        CREATE FUNCTION cdos_context_memory_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          RAISE EXCEPTION 'context memory records are append-only' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_context_memory_append_only() FROM PUBLIC")
    # Defense in depth: a stored approve/reject must come from someone other than the proposer
    # and must bind the reviewed version's exact digest (invoker rights; RLS still applies).
    op.execute(
        """
        CREATE FUNCTION cdos_context_review_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          v_proposer uuid;
          v_digest text;
        BEGIN
          SELECT proposer_actor_id, content_digest INTO v_proposer, v_digest
            FROM public.context_fact_version
           WHERE tenant_id = NEW.tenant_id AND fact_id = NEW.fact_id
             AND version = NEW.version;
          IF v_digest IS NULL OR v_digest IS DISTINCT FROM NEW.content_digest THEN
            RAISE EXCEPTION 'context review digest mismatch' USING ERRCODE = '42501';
          END IF;
          IF NEW.verdict IN ('approve', 'reject') AND v_proposer = NEW.reviewer_actor_id THEN
            RAISE EXCEPTION 'context self-review denied' USING ERRCODE = '42501';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_context_review_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER context_fact_review_guard BEFORE INSERT ON context_fact_review "
        "FOR EACH ROW EXECUTE FUNCTION cdos_context_review_guard()"
    )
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
            "FOR EACH ROW EXECUTE FUNCTION cdos_context_memory_append_only()"
        )

    # Transactional memory audit, mirroring the ENG-034 approval path: one narrow definer
    # function limited to context-fact (or redacted) records for the transaction's own tenant.
    op.execute(
        "CREATE POLICY audit_event_memory_append ON audit_event FOR INSERT "
        "TO cdos_schema_owner WITH CHECK ("
        f"{_TENANT_EXPRESSION} AND resource_type IN ('context_fact', 'redacted'))"
    )
    op.execute(
        """
        CREATE FUNCTION cdos_append_memory_audit(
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
            RAISE EXCEPTION 'memory audit tenant scope' USING ERRCODE = '42501';
          END IF;
          IF p_resource_type NOT IN ('context_fact', 'redacted') THEN
            RAISE EXCEPTION 'memory audit resource scope' USING ERRCODE = '42501';
          END IF;
          IF p_operation NOT IN ('memory_propose', 'memory_review', 'memory_revoke',
                                 'read') THEN
            RAISE EXCEPTION 'memory audit operation scope' USING ERRCODE = '42501';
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
    # Evaluation-only migration reversal; audit rows written for context memory are retained.
    op.execute(f"DROP FUNCTION {_AUDIT_FUNCTION_SIGNATURE}")
    op.execute("DROP POLICY audit_event_memory_append ON audit_event")
    for table in reversed(_TABLES):
        op.drop_table(table)
    op.execute("DROP FUNCTION cdos_context_review_guard()")
    op.execute("DROP FUNCTION cdos_context_memory_append_only()")
