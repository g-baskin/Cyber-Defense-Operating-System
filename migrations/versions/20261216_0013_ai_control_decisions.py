"""Persist ENG-030 agent-control decisions as an append-only, chain-checked log (ENG-032, V19).

Revision ID: 20261216_0013
Revises: 20261216_0011
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0013"
# NOTE: rebase at merge. 0012 (ENG-024 retention) is in flight; if it merges first,
# set down_revision to "20261216_0012". Chained to main's current head (0011) for now.
down_revision = "20261216_0011"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_SHA256 = "~ '^[0-9a-f]{64}$'"


def upgrade() -> None:
    op.create_table(
        "ai_control_decision",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("scenario_id", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("decision", sa.String(30), nullable=False),
        sa.Column("reason", sa.String(40), nullable=False),
        sa.Column("approval_reason", sa.String(40), nullable=True),
        sa.Column("decision_id", sa.String(64), nullable=False),
        sa.Column("policy_version", sa.String(64), nullable=False),
        sa.Column("execution", sa.String(30), nullable=False),
        sa.Column("executed", sa.Boolean(), nullable=False),
        sa.Column("previous_digest", sa.String(64), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("recorded_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "run_id", "sequence", name="pk_ai_control_decision"),
        sa.UniqueConstraint("tenant_id", "run_id", "digest", name="uq_ai_control_decision_digest"),
        sa.CheckConstraint("sequence BETWEEN 1 AND 200", name="ck_ai_control_decision_sequence"),
        sa.CheckConstraint(
            "kind IN ('tool_use', 'approval', 'memory_write')", name="ck_ai_control_decision_kind"
        ),
        # Only two outcomes exist; nothing in P1 is ever executed.
        sa.CheckConstraint(
            "decision IN ('denied', 'allowed_contract_only') "
            "AND execution = 'execution_disabled' AND executed = false",
            name="ck_ai_control_decision_no_execution",
        ),
        sa.CheckConstraint(
            "reason ~ '^[a-z_]{1,40}$' AND (approval_reason IS NULL "
            "OR approval_reason ~ '^[a-z_]{1,40}$')",
            name="ck_ai_control_decision_reason",
        ),
        sa.CheckConstraint(
            f"decision_id {_SHA256} AND previous_digest {_SHA256} AND digest {_SHA256}",
            name="ck_ai_control_decision_digests",
        ),
    )
    op.execute(
        """
        CREATE FUNCTION cdos_ai_control_decision_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        DECLARE
          prior text;
        BEGIN
          IF TG_OP <> 'INSERT' THEN
            RAISE EXCEPTION 'ai control decisions are append-only' USING ERRCODE = '42501';
          END IF;
          IF NEW.sequence = 1 THEN
            prior := '0000000000000000000000000000000000000000000000000000000000000000';
          ELSE
            SELECT d.digest INTO prior FROM public.ai_control_decision d
             WHERE d.tenant_id = NEW.tenant_id AND d.run_id = NEW.run_id
               AND d.sequence = NEW.sequence - 1;
          END IF;
          IF prior IS NULL OR prior IS DISTINCT FROM NEW.previous_digest THEN
            RAISE EXCEPTION 'ai control decision chain broken' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_ai_control_decision_guard() FROM PUBLIC")
    op.execute("ALTER TABLE ai_control_decision ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_control_decision FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY ai_control_decision_tenant_isolation ON ai_control_decision "
        f"USING ({_TENANT_EXPRESSION}) WITH CHECK ({_TENANT_EXPRESSION})"
    )
    op.execute("REVOKE ALL ON ai_control_decision FROM PUBLIC, cdos_audit_append")
    op.execute("GRANT SELECT, INSERT ON ai_control_decision TO cdos_runtime")
    op.execute(
        "CREATE TRIGGER ai_control_decision_guard BEFORE INSERT OR UPDATE OR DELETE "
        "ON ai_control_decision FOR EACH ROW EXECUTE FUNCTION cdos_ai_control_decision_guard()"
    )


def downgrade() -> None:
    # Evaluation-only reversal; audit rows written for control decisions are retained.
    op.drop_table("ai_control_decision")
    op.execute("DROP FUNCTION cdos_ai_control_decision_guard()")
