"""Store bounded ENG-012 fixture query summaries on job records; add query outcome codes.

Revision ID: 20261216_0006
Revises: 20261216_0004
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0006"
# NOTE: rebase at merge. ENG-008 may add 20261216_0005 in parallel; chain to it if it lands first.
down_revision = "20261216_0004"
branch_labels = None
depends_on = None

_BASE_ERROR_CODES = (
    "'executor_failed', 'executor_timeout', 'result_rejected', 'lease_expired', "
    "'deadline_exceeded', 'authorization_revoked', 'version_changed'"
)


def upgrade() -> None:
    op.add_column("job_run", sa.Column("result_summary", postgresql.JSONB(), nullable=True))
    # Summaries are small, row-free objects and exist only on finished jobs.
    op.create_check_constraint(
        "ck_job_run_result_summary",
        "job_run",
        "result_summary IS NULL OR (jsonb_typeof(result_summary) = 'object' "
        "AND octet_length(result_summary::text) <= 4096 "
        "AND status IN ('succeeded', 'failed', 'cancelled'))",
    )
    op.drop_constraint("ck_job_run_error_code", "job_run", type_="check")
    op.create_check_constraint(
        "ck_job_run_error_code",
        "job_run",
        f"error_code IS NULL OR error_code IN ({_BASE_ERROR_CODES}, "
        "'query_invalid', 'source_unavailable')",
    )
    # Defense in depth: a summary is written only when an active attempt finishes and is
    # cleared only by a requeue; it cannot be rewritten afterwards.
    op.execute(
        """
        CREATE FUNCTION cdos_job_run_summary_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          IF NEW.result_summary IS DISTINCT FROM OLD.result_summary
             AND NOT (OLD.status IN ('leased', 'running')
                      AND NEW.status IN ('succeeded', 'failed', 'cancelled'))
             AND NOT (NEW.result_summary IS NULL AND NEW.status = 'queued') THEN
            RAISE EXCEPTION 'job result summary is immutable' USING ERRCODE = '42501';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    op.execute(
        "CREATE TRIGGER job_run_summary_guard BEFORE UPDATE ON job_run "
        "FOR EACH ROW EXECUTE FUNCTION cdos_job_run_summary_guard()"
    )


def downgrade() -> None:
    # Evaluation-only reversal; rows using the new error codes must be cleared first.
    op.execute("DROP TRIGGER job_run_summary_guard ON job_run")
    op.execute("DROP FUNCTION cdos_job_run_summary_guard()")
    op.drop_constraint("ck_job_run_error_code", "job_run", type_="check")
    op.create_check_constraint(
        "ck_job_run_error_code",
        "job_run",
        f"error_code IS NULL OR error_code IN ({_BASE_ERROR_CODES})",
    )
    op.drop_constraint("ck_job_run_result_summary", "job_run", type_="check")
    op.drop_column("job_run", "result_summary")
