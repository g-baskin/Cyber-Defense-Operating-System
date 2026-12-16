"""Create tenant-scoped alerts, cases, links, timeline, verdicts and answers (ENG-036).

Revision ID: 20261216_0011
Revises: 20261216_0010
"""

# NOTE: rebase at merge. Another package may take 0011/0012; re-point down_revision then.

from typing import Any

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0011"
down_revision = "20261216_0010"
branch_labels = None
depends_on = None

_TENANT = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_TABLES = (
    "security_alert",
    "investigation_case",
    "case_link",
    "case_timeline_event",
    "case_verdict",
    "case_verdict_review",
    "case_question_answer",
)
_SEVERITY = "severity IN ('low', 'medium', 'high', 'critical')"
_EVIDENCE = "jsonb_typeof(evidence) = 'array' AND jsonb_array_length(evidence) <= 20"
_AUDIT_SIGNATURE = (
    "cdos_append_case_audit(uuid, uuid, uuid, uuid, integer, uuid, uuid, uuid, uuid, "
    "text, text, text, text, uuid, text, text, text, timestamptz, text, text)"
)


def _uuid(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=nullable)


def _time(name: str) -> sa.Column[Any]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False)


def upgrade() -> None:
    op.create_table(
        "security_alert",
        _uuid("tenant_id"),
        _uuid("alert_id"),
        sa.Column("use_case_id", sa.String(80), nullable=False),
        sa.Column("use_case_version", sa.String(20), nullable=False),
        sa.Column("technique_id", sa.String(12), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("title", sa.String(120), nullable=False),
        _time("observed_at"),
        sa.Column("evidence", postgresql.JSONB(), nullable=False),
        _uuid("created_by"),
        _time("created_at"),
        sa.PrimaryKeyConstraint("tenant_id", "alert_id", name="pk_security_alert"),
        sa.CheckConstraint(_SEVERITY, name="ck_security_alert_severity"),
        sa.CheckConstraint(
            "technique_id ~ '^T[0-9]{4}([.][0-9]{3})?$'", name="ck_security_alert_technique"
        ),
        sa.CheckConstraint(
            f"{_EVIDENCE} AND jsonb_array_length(evidence) >= 1", name="ck_security_alert_evidence"
        ),
    )
    op.create_table(
        "investigation_case",
        _uuid("tenant_id"),
        _uuid("case_id"),
        sa.Column("title", sa.String(120), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        _uuid("created_by"),
        _time("created_at"),
        sa.PrimaryKeyConstraint("tenant_id", "case_id", name="pk_investigation_case"),
        sa.CheckConstraint(_SEVERITY, name="ck_investigation_case_severity"),
    )
    case_fk = sa.ForeignKeyConstraint(
        ["tenant_id", "case_id"],
        ["investigation_case.tenant_id", "investigation_case.case_id"],
    )
    op.create_table(
        "case_link",
        _uuid("tenant_id"),
        _uuid("case_id"),
        sa.Column("kind", sa.String(10), nullable=False),
        _uuid("target_id"),
        sa.Column("content_digest", sa.String(64), nullable=True),
        _uuid("linked_by"),
        _time("linked_at"),
        sa.PrimaryKeyConstraint("tenant_id", "case_id", "kind", "target_id", name="pk_case_link"),
        case_fk,
        sa.CheckConstraint("kind IN ('alert', 'finding', 'evidence')", name="ck_case_link_kind"),
        sa.CheckConstraint(
            "(kind = 'evidence') = (content_digest IS NOT NULL) "
            "AND (content_digest IS NULL OR content_digest ~ '^[0-9a-f]{64}$')",
            name="ck_case_link_digest",
        ),
    )
    op.create_table(
        "case_timeline_event",
        _uuid("tenant_id"),
        _uuid("case_id"),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        _uuid("actor_id"),
        sa.Column("actor_kind", sa.String(10), nullable=False),
        _uuid("ref_id", nullable=True),
        sa.Column("value", sa.String(120), nullable=True),
        _time("recorded_at"),
        sa.PrimaryKeyConstraint("tenant_id", "case_id", "sequence", name="pk_case_timeline_event"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "case_id"],
            ["investigation_case.tenant_id", "investigation_case.case_id"],
        ),
        sa.CheckConstraint("sequence >= 1", name="ck_case_timeline_sequence"),
        sa.CheckConstraint(
            "kind IN ('case_opened', 'status_changed', 'owner_assigned', 'alert_linked', "
            "'finding_linked', 'evidence_linked', 'verdict_proposed', 'verdict_reviewed', "
            "'question_answered')",
            name="ck_case_timeline_kind",
        ),
        sa.CheckConstraint("actor_kind IN ('human', 'agent')", name="ck_case_timeline_actor"),
    )
    op.create_table(
        "case_verdict",
        _uuid("tenant_id"),
        _uuid("verdict_id"),
        _uuid("case_id"),
        sa.Column("determination", sa.String(30), nullable=False),
        sa.Column("confidence", sa.String(10), nullable=False),
        sa.Column("rationale_summary", sa.String(500), nullable=False),
        sa.Column("evidence", postgresql.JSONB(), nullable=False),
        _uuid("author_id"),
        sa.Column("author_kind", sa.String(10), nullable=False),
        sa.Column("agent_ref", sa.String(120), nullable=True),
        _time("created_at"),
        sa.PrimaryKeyConstraint("tenant_id", "verdict_id", name="pk_case_verdict"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "case_id"],
            ["investigation_case.tenant_id", "investigation_case.case_id"],
        ),
        sa.CheckConstraint(
            "determination IN ('true_positive', 'benign_true_positive', 'false_positive', "
            "'inconclusive')",
            name="ck_case_verdict_determination",
        ),
        sa.CheckConstraint("confidence IN ('low', 'medium', 'high')", name="ck_case_verdict_conf"),
        sa.CheckConstraint(
            "char_length(rationale_summary) BETWEEN 20 AND 500", name="ck_case_verdict_rationale"
        ),
        sa.CheckConstraint(
            f"{_EVIDENCE} AND jsonb_array_length(evidence) >= 1", name="ck_case_verdict_evidence"
        ),
        sa.CheckConstraint(
            "(author_kind = 'agent') = (agent_ref IS NOT NULL) "
            "AND author_kind IN ('human', 'agent')",
            name="ck_case_verdict_author",
        ),
    )
    op.create_table(
        "case_verdict_review",
        _uuid("tenant_id"),
        _uuid("verdict_id"),
        _uuid("reviewer_id"),
        sa.Column("decision", sa.String(10), nullable=False),
        _time("reviewed_at"),
        # One review per verdict: a confirmed or rejected verdict is final (append-only).
        sa.PrimaryKeyConstraint("tenant_id", "verdict_id", name="pk_case_verdict_review"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "verdict_id"], ["case_verdict.tenant_id", "case_verdict.verdict_id"]
        ),
        sa.CheckConstraint("decision IN ('confirm', 'reject')", name="ck_case_review_decision"),
    )
    op.create_table(
        "case_question_answer",
        _uuid("tenant_id"),
        _uuid("case_id"),
        sa.Column("question_id", sa.String(80), nullable=False),
        sa.Column("question_version", sa.String(20), nullable=False),
        sa.Column("outcome", sa.String(40), nullable=False),
        sa.Column("evidence", postgresql.JSONB(), nullable=False),
        _uuid("answered_by"),
        _time("answered_at"),
        sa.PrimaryKeyConstraint(
            "tenant_id", "case_id", "question_id", "question_version", name="pk_case_answer"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "case_id"],
            ["investigation_case.tenant_id", "investigation_case.case_id"],
        ),
        sa.CheckConstraint(
            "outcome IN ('evidence_supported', 'unknown_data_unavailable', "
            "'no_matching_activity_complete_zero')",
            name="ck_case_answer_outcome",
        ),
        sa.CheckConstraint(
            f"{_EVIDENCE} AND (outcome = 'unknown_data_unavailable' "
            "OR jsonb_array_length(evidence) >= 1)",
            name="ck_case_answer_evidence",
        ),
    )

    op.execute(
        """
        CREATE FUNCTION cdos_case_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          RAISE EXCEPTION 'case records are append-only' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_case_append_only() FROM PUBLIC")
    # Defense in depth for separation of duties: a reviewer is never the verdict's author.
    op.execute(
        """
        CREATE FUNCTION cdos_case_review_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          author uuid;
        BEGIN
          SELECT author_id INTO author FROM public.case_verdict
           WHERE tenant_id = NEW.tenant_id AND verdict_id = NEW.verdict_id;
          IF author IS NULL OR author = NEW.reviewer_id THEN
            RAISE EXCEPTION 'reviewer must differ from author' USING ERRCODE = '42501';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_case_review_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER case_verdict_review_guard BEFORE INSERT ON case_verdict_review "
        "FOR EACH ROW EXECUTE FUNCTION cdos_case_review_guard()"
    )
    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_tenant_isolation ON {table} "
            f"USING ({_TENANT}) WITH CHECK ({_TENANT})"
        )
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC, cdos_audit_append")
        op.execute(f"GRANT SELECT, INSERT ON {table} TO cdos_runtime")
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION cdos_case_append_only()"
        )

    # Serialize case mutations: the runtime role has SELECT/INSERT only (no FOR UPDATE), so a
    # narrow definer function row-locks one case of the transaction's own tenant. It returns
    # false when the case does not exist there; it reads and changes nothing else.
    op.execute(
        """
        CREATE FUNCTION cdos_lock_case(p_case_id uuid) RETURNS boolean
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          PERFORM 1 FROM public.investigation_case
           WHERE tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid
             AND case_id = p_case_id
           FOR UPDATE;
          RETURN FOUND;
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_lock_case(uuid) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION cdos_lock_case(uuid) TO cdos_runtime")

    # Same-transaction case audit (mirrors ENG-034): one narrow definer function limited to case
    # (or redacted) records for the transaction's own tenant.
    op.execute(
        "CREATE POLICY audit_event_case_append ON audit_event FOR INSERT "
        f"TO cdos_schema_owner WITH CHECK ({_TENANT} AND resource_type IN ('case', 'redacted'))"
    )
    op.execute(
        """
        CREATE FUNCTION cdos_append_case_audit(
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
            RAISE EXCEPTION 'case audit tenant scope' USING ERRCODE = '42501';
          END IF;
          IF p_resource_type NOT IN ('case', 'redacted') THEN
            RAISE EXCEPTION 'case audit resource scope' USING ERRCODE = '42501';
          END IF;
          IF p_operation NOT IN ('create', 'update', 'assess', 'read', 'export') THEN
            RAISE EXCEPTION 'case audit operation scope' USING ERRCODE = '42501';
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
    op.execute(f"REVOKE ALL ON FUNCTION {_AUDIT_SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {_AUDIT_SIGNATURE} TO cdos_runtime")


def downgrade() -> None:
    # Evaluation-only reversal; audit rows written for cases are retained.
    op.execute(f"DROP FUNCTION {_AUDIT_SIGNATURE}")
    op.execute("DROP POLICY audit_event_case_append ON audit_event")
    op.execute("DROP FUNCTION cdos_lock_case(uuid)")
    for table in reversed(_TABLES):
        op.drop_table(table)
    op.execute("DROP FUNCTION cdos_case_review_guard()")
    op.execute("DROP FUNCTION cdos_case_append_only()")
