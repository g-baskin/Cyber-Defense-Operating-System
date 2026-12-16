"""Retention policies, legal holds, disposition tombstones and guarded deletion (ENG-024).

Revision ID: 20261216_0012
Revises: 20261216_0010
"""

# NOTE: rebase at merge. ENG-036 concurrently takes revision 0011; when both land, set
# down_revision to the ENG-036 revision so the chain stays linear.

from typing import Any

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0012"
down_revision = "20261216_0010"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_SHA256 = "~ '^[0-9a-f]{64}$'"
_RECORD_CLASSES = (
    "'evidence_query_result_summary', 'evidence_normalized_event_sample', "
    "'evidence_assessment_output', 'evidence_ai_inventory_snapshot', 'findings_report', "
    "'audit_event'"
)
_EVIDENCE_CLASSES = (
    "'evidence_query_result_summary', 'evidence_normalized_event_sample', "
    "'evidence_assessment_output', 'evidence_ai_inventory_snapshot', 'findings_report'"
)
_HOLD_REASONS = "'legal_matter', 'investigation', 'records_request'"
_TABLES = (
    "retention_policy",
    "retention_policy_approval",
    "legal_hold",
    "legal_hold_event",
    "disposition_tombstone",
)
_AUDIT_FUNCTION_SIGNATURE = (
    "cdos_append_retention_audit(uuid, uuid, uuid, uuid, integer, uuid, uuid, uuid, uuid, "
    "text, text, text, text, uuid, text, text, text, timestamptz, text, text)"
)
_ORIGINAL_GUARD = """
        CREATE OR REPLACE FUNCTION cdos_evidence_record_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          prior_version integer;
          prior_kind text;
        BEGIN
          IF TG_OP IN ('UPDATE', 'DELETE') THEN
            RAISE EXCEPTION 'sealed evidence is immutable' USING ERRCODE = '42501';
          END IF;
          IF NEW.supersedes_id IS NOT NULL THEN
            SELECT version, kind INTO prior_version, prior_kind FROM public.evidence_record
             WHERE tenant_id = NEW.tenant_id AND evidence_id = NEW.supersedes_id;
            IF prior_version IS NULL OR NEW.version <> prior_version + 1
               OR NEW.kind IS DISTINCT FROM prior_kind THEN
              RAISE EXCEPTION 'invalid evidence version chain' USING ERRCODE = '23514';
            END IF;
          END IF;
          RETURN NEW;
        END
        $fn$
"""


def _uuid(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=nullable)


def _at(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "retention_policy",
        _uuid("tenant_id"),
        sa.Column("record_class", sa.String(40), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("retention_days", sa.Integer(), nullable=False),
        _uuid("proposed_by"),
        _uuid("proposed_membership_id"),
        _at("proposed_at"),
        sa.Column("policy_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id", "record_class", "version", name="pk_retention_policy"
        ),
        sa.CheckConstraint(f"record_class IN ({_RECORD_CLASSES})", name="ck_retention_class"),
        sa.CheckConstraint("version BETWEEN 1 AND 1000", name="ck_retention_version"),
        sa.CheckConstraint("retention_days BETWEEN 1 AND 3650", name="ck_retention_days"),
        sa.CheckConstraint(f"policy_digest {_SHA256}", name="ck_retention_digest"),
    )
    op.create_table(
        "retention_policy_approval",
        _uuid("tenant_id"),
        sa.Column("record_class", sa.String(40), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        _uuid("approved_by"),
        _uuid("approved_membership_id"),
        _at("approved_at"),
        sa.Column("policy_digest", sa.String(64), nullable=False),
        # One approval per version: concurrent approvals cannot both commit.
        sa.PrimaryKeyConstraint(
            "tenant_id", "record_class", "version", name="pk_retention_policy_approval"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "record_class", "version"],
            [
                "retention_policy.tenant_id",
                "retention_policy.record_class",
                "retention_policy.version",
            ],
            name="fk_retention_policy_approval_policy",
        ),
    )
    op.create_table(
        "legal_hold",
        _uuid("tenant_id"),
        _uuid("hold_id"),
        sa.Column("scope_kind", sa.String(10), nullable=False),
        sa.Column("evidence_ids", postgresql.ARRAY(postgresql.UUID(as_uuid=True)), nullable=False),
        sa.Column("record_class", sa.String(40), nullable=True),
        _uuid("job_id", nullable=True),
        _at("sealed_from", nullable=True),
        _at("sealed_to", nullable=True),
        sa.Column("reason_code", sa.String(20), nullable=False),
        sa.Column("matter_ref", sa.String(64), nullable=False),
        _uuid("placed_by"),
        _uuid("placed_membership_id"),
        _at("placed_at"),
        sa.PrimaryKeyConstraint("tenant_id", "hold_id", name="pk_legal_hold"),
        sa.CheckConstraint(
            "(scope_kind = 'items' AND cardinality(evidence_ids) BETWEEN 1 AND 50 "
            "AND record_class IS NULL AND job_id IS NULL AND sealed_from IS NULL "
            "AND sealed_to IS NULL) OR "
            "(scope_kind = 'query' AND cardinality(evidence_ids) = 0 "
            "AND (record_class IS NOT NULL OR job_id IS NOT NULL OR sealed_from IS NOT NULL "
            "OR sealed_to IS NOT NULL))",
            name="ck_legal_hold_scope",
        ),
        sa.CheckConstraint(
            f"record_class IS NULL OR record_class IN ({_EVIDENCE_CLASSES})",
            name="ck_legal_hold_class",
        ),
        sa.CheckConstraint(
            "sealed_from IS NULL OR sealed_to IS NULL OR sealed_to > sealed_from",
            name="ck_legal_hold_window",
        ),
        sa.CheckConstraint(f"reason_code IN ({_HOLD_REASONS})", name="ck_legal_hold_reason"),
        sa.CheckConstraint(
            "matter_ref ~ '^[A-Za-z0-9._:-]{1,64}$'", name="ck_legal_hold_matter_ref"
        ),
    )
    op.create_table(
        "legal_hold_event",
        _uuid("tenant_id"),
        _uuid("hold_id"),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(10), nullable=False),
        sa.Column("reason_code", sa.String(20), nullable=False),
        _uuid("actor_id"),
        _uuid("membership_id"),
        _at("recorded_at"),
        # A hold is placed once (sequence 1) and released at most once (sequence 2).
        sa.PrimaryKeyConstraint("tenant_id", "hold_id", "sequence", name="pk_legal_hold_event"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "hold_id"],
            ["legal_hold.tenant_id", "legal_hold.hold_id"],
            name="fk_legal_hold_event_hold",
        ),
        sa.CheckConstraint(
            "(sequence = 1 AND action = 'placed') OR (sequence = 2 AND action = 'released')",
            name="ck_legal_hold_event_sequence",
        ),
        sa.CheckConstraint(
            f"reason_code IN ({_HOLD_REASONS}, 'matter_closed', 'placed_in_error')",
            name="ck_legal_hold_event_reason",
        ),
    )
    op.create_table(
        "disposition_tombstone",
        _uuid("tenant_id"),
        _uuid("evidence_id"),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("record_class", sa.String(40), nullable=False),
        sa.Column("classification", sa.String(15), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("record_digest", sa.String(64), nullable=False),
        _at("sealed_at"),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("retention_days", sa.Integer(), nullable=False),
        _at("eligible_at"),
        _uuid("run_id"),
        sa.Column("reason_code", sa.String(20), nullable=False),
        _uuid("disposed_by"),
        _uuid("disposed_membership_id"),
        _at("disposed_at"),
        sa.Column("tombstone_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "evidence_id", name="pk_disposition_tombstone"),
        sa.CheckConstraint(
            f"record_class IN ({_EVIDENCE_CLASSES})", name="ck_disposition_tombstone_class"
        ),
        sa.CheckConstraint(
            "reason_code = 'retention_expired'", name="ck_disposition_tombstone_reason"
        ),
        sa.CheckConstraint(
            "disposed_at >= eligible_at AND eligible_at > sealed_at",
            name="ck_disposition_tombstone_times",
        ),
        sa.CheckConstraint(
            f"content_digest {_SHA256} AND record_digest {_SHA256} "
            f"AND tombstone_digest {_SHA256}",
            name="ck_disposition_tombstone_digests",
        ),
    )
    op.create_index("ix_disposition_tombstone_run", "disposition_tombstone", ["tenant_id", "run_id"])

    op.execute(
        """
        CREATE FUNCTION cdos_retention_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          RAISE EXCEPTION 'retention records are append-only' USING ERRCODE = '42501';
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_retention_append_only() FROM PUBLIC")
    # Separation of duties in the database too: the approver must differ from the proposer and
    # approve exactly the proposed digest.
    op.execute(
        """
        CREATE FUNCTION cdos_retention_approval_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          proposer uuid;
          digest text;
        BEGIN
          SELECT proposed_by, policy_digest INTO proposer, digest
            FROM public.retention_policy
           WHERE tenant_id = NEW.tenant_id AND record_class = NEW.record_class
             AND version = NEW.version;
          IF proposer IS NULL OR proposer = NEW.approved_by
             OR digest IS DISTINCT FROM NEW.policy_digest THEN
            RAISE EXCEPTION 'retention approval requires a different approver'
              USING ERRCODE = '42501';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_retention_approval_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER retention_policy_approval_guard BEFORE INSERT "
        "ON retention_policy_approval FOR EACH ROW "
        "EXECUTE FUNCTION cdos_retention_approval_guard()"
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
            "FOR EACH ROW EXECUTE FUNCTION cdos_retention_append_only()"
        )

    # Single definition of "held", used by the deletion guard and by the service: the sealed
    # ENG-008 flag, or any unreleased item or query-scoped hold of the same tenant.
    op.execute(
        f"""
        CREATE FUNCTION cdos_evidence_held(
          p_tenant_id uuid, p_evidence_id uuid, p_kind text, p_job_id uuid,
          p_sealed_at timestamptz, p_legal_hold boolean
        ) RETURNS boolean
        LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
          SELECT p_legal_hold OR EXISTS (
            SELECT 1 FROM public.legal_hold h
             WHERE h.tenant_id = p_tenant_id
               AND NOT EXISTS (
                 SELECT 1 FROM public.legal_hold_event e
                  WHERE e.tenant_id = h.tenant_id AND e.hold_id = h.hold_id
                    AND e.action = 'released')
               AND (
                 (h.scope_kind = 'items' AND p_evidence_id = ANY (h.evidence_ids))
                 OR (h.scope_kind = 'query'
                     AND (h.record_class IS NULL OR h.record_class =
                          CASE WHEN p_kind = 'report' THEN 'findings_report'
                               ELSE 'evidence_' || p_kind END)
                     AND (h.job_id IS NULL OR h.job_id = p_job_id)
                     AND (h.sealed_from IS NULL OR p_sealed_at >= h.sealed_from)
                     AND (h.sealed_to IS NULL OR p_sealed_at < h.sealed_to))
               )
          )
        $fn$
        """
    )
    op.execute(
        "REVOKE ALL ON FUNCTION cdos_evidence_held(uuid, uuid, text, uuid, timestamptz, boolean) "
        "FROM PUBLIC"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION "
        "cdos_evidence_held(uuid, uuid, text, uuid, timestamptz, boolean) TO cdos_runtime"
    )

    # Evidence stays immutable; DELETE is permitted only for a same-tenant row that has a
    # matching disposition tombstone and is not held. Applies to every role that fires triggers.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION cdos_evidence_record_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          prior_version integer;
          prior_kind text;
        BEGIN
          IF TG_OP = 'UPDATE' THEN
            RAISE EXCEPTION 'sealed evidence is immutable' USING ERRCODE = '42501';
          END IF;
          IF TG_OP = 'DELETE' THEN
            IF NOT EXISTS (
                 SELECT 1 FROM public.disposition_tombstone t
                  WHERE t.tenant_id = OLD.tenant_id AND t.evidence_id = OLD.evidence_id
                    AND t.record_digest = OLD.record_digest)
               OR public.cdos_evidence_held(OLD.tenant_id, OLD.evidence_id, OLD.kind,
                                            OLD.job_id, OLD.sealed_at, OLD.legal_hold) THEN
              RAISE EXCEPTION 'sealed evidence is immutable' USING ERRCODE = '42501';
            END IF;
            RETURN OLD;
          END IF;
          IF NEW.supersedes_id IS NOT NULL THEN
            SELECT version, kind INTO prior_version, prior_kind FROM public.evidence_record
             WHERE tenant_id = NEW.tenant_id AND evidence_id = NEW.supersedes_id;
            IF prior_version IS NULL OR NEW.version <> prior_version + 1
               OR NEW.kind IS DISTINCT FROM prior_kind THEN
              RAISE EXCEPTION 'invalid evidence version chain' USING ERRCODE = '23514';
            END IF;
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )

    # Row locks. The runtime role has no UPDATE/DELETE on evidence, so locking and the guarded
    # delete go through narrow definer functions bound to the transaction's tenant. Disposition
    # takes FOR UPDATE; hold placement takes FOR KEY SHARE, so whichever locks first wins and
    # the other re-evaluates after commit.
    op.execute(
        """
        CREATE FUNCTION cdos_lock_evidence(p_evidence_ids uuid[], p_exclusive boolean)
        RETURNS SETOF uuid
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          tenant uuid := NULLIF(current_setting('cdos.tenant_id', true), '')::uuid;
        BEGIN
          IF tenant IS NULL OR cardinality(p_evidence_ids) > 500 THEN
            RAISE EXCEPTION 'evidence lock scope' USING ERRCODE = '42501';
          END IF;
          IF p_exclusive THEN
            RETURN QUERY SELECT r.evidence_id FROM public.evidence_record r
              WHERE r.tenant_id = tenant AND r.evidence_id = ANY (p_evidence_ids)
              ORDER BY r.evidence_id FOR UPDATE;
          ELSE
            RETURN QUERY SELECT r.evidence_id FROM public.evidence_record r
              WHERE r.tenant_id = tenant AND r.evidence_id = ANY (p_evidence_ids)
              ORDER BY r.evidence_id FOR KEY SHARE;
          END IF;
        END
        $fn$
        """
    )
    op.execute(
        """
        CREATE FUNCTION cdos_dispose_evidence(p_evidence_id uuid) RETURNS void
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          tenant uuid := NULLIF(current_setting('cdos.tenant_id', true), '')::uuid;
          removed integer;
        BEGIN
          IF tenant IS NULL THEN
            RAISE EXCEPTION 'disposition tenant scope' USING ERRCODE = '42501';
          END IF;
          DELETE FROM public.evidence_record
           WHERE tenant_id = tenant AND evidence_id = p_evidence_id;
          GET DIAGNOSTICS removed = ROW_COUNT;
          IF removed <> 1 THEN
            RAISE EXCEPTION 'disposition target missing' USING ERRCODE = '42501';
          END IF;
        END
        $fn$
        """
    )
    for signature in ("cdos_lock_evidence(uuid[], boolean)", "cdos_dispose_evidence(uuid)"):
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO cdos_runtime")

    # Transactional retention audit, mirroring ENG-034/037: one narrow definer function limited
    # to retention resources (or redacted) for the transaction's own tenant.
    op.execute(
        "CREATE POLICY audit_event_retention_append ON audit_event FOR INSERT "
        "TO cdos_schema_owner WITH CHECK ("
        f"{_TENANT_EXPRESSION} AND resource_type IN ('retention_policy', 'legal_hold', "
        "'disposition_run', 'evidence_export', 'evidence', 'redacted'))"
    )
    op.execute(
        """
        CREATE FUNCTION cdos_append_retention_audit(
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
            RAISE EXCEPTION 'retention audit tenant scope' USING ERRCODE = '42501';
          END IF;
          IF p_resource_type NOT IN ('retention_policy', 'legal_hold', 'disposition_run',
                                     'evidence_export', 'evidence', 'redacted') THEN
            RAISE EXCEPTION 'retention audit resource scope' USING ERRCODE = '42501';
          END IF;
          IF p_operation NOT IN ('retention_propose', 'retention_approve', 'hold_place',
                                 'hold_release', 'disposition_plan', 'disposition_execute',
                                 'export') THEN
            RAISE EXCEPTION 'retention audit operation scope' USING ERRCODE = '42501';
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
    # Evaluation-only reversal. Disposed evidence is not restored; audit rows are retained.
    op.execute(_ORIGINAL_GUARD)
    op.execute(f"DROP FUNCTION {_AUDIT_FUNCTION_SIGNATURE}")
    op.execute("DROP POLICY audit_event_retention_append ON audit_event")
    op.execute("DROP FUNCTION cdos_dispose_evidence(uuid)")
    op.execute("DROP FUNCTION cdos_lock_evidence(uuid[], boolean)")
    op.execute("DROP FUNCTION cdos_evidence_held(uuid, uuid, text, uuid, timestamptz, boolean)")
    for table in reversed(_TABLES):
        op.drop_table(table)
    op.execute("DROP FUNCTION cdos_retention_approval_guard()")
    op.execute("DROP FUNCTION cdos_retention_append_only()")
