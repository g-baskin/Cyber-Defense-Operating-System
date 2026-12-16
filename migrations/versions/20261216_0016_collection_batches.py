"""Sealed collection batches: the ENG-016b hand-off from a fixture query job to normalization.

A succeeded ``fixture_query`` job seals its returned rows as one ``collection_batch`` evidence
record in the same transaction that finishes the job, and the job row keeps the reference
(evidence ID and content digest). One batch per job; the reference is written only on the
running -> succeeded transition and is immutable afterwards.

Revision ID: 20261216_0016
Revises: 20261216_0014
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0016"
# NOTE: rebase at merge. 0015 (intel) is in flight; set down_revision to main's head at
# merge time. Chained to main's current head (0014, security graph) for now.
down_revision = "20261216_0014"
branch_labels = None
depends_on = None

_KINDS = (
    "'query_result_summary', 'normalized_event_sample', 'assessment_output', "
    "'report', 'ai_inventory_snapshot'"
)
_EVIDENCE_CLASSES = (
    "'evidence_query_result_summary', 'evidence_normalized_event_sample', "
    "'evidence_assessment_output', 'evidence_ai_inventory_snapshot', 'findings_report'"
)
_BATCH_CLASS = "'evidence_collection_batch'"
_CLASS_CHECKS = (
    # (table, constraint, expression template); {classes} is the evidence class list.
    ("retention_policy", "ck_retention_class", "record_class IN ({classes}, 'audit_event')"),
    (
        "legal_hold",
        "ck_legal_hold_class",
        "record_class IS NULL OR record_class IN ({classes})",
    ),
    ("disposition_tombstone", "ck_disposition_tombstone_class", "record_class IN ({classes})"),
)


def _set_checks(*, with_batch: bool) -> None:
    kinds = _KINDS + (", 'collection_batch'" if with_batch else "")
    classes = _EVIDENCE_CLASSES + (f", {_BATCH_CLASS}" if with_batch else "")
    op.drop_constraint("ck_evidence_record_kind", "evidence_record", type_="check")
    op.create_check_constraint("ck_evidence_record_kind", "evidence_record", f"kind IN ({kinds})")
    for table, name, template in _CLASS_CHECKS:
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, template.format(classes=classes))


def upgrade() -> None:
    _set_checks(with_batch=True)
    op.create_index(
        "uq_evidence_record_collection_batch_job",
        "evidence_record",
        ["tenant_id", "job_id"],
        unique=True,
        postgresql_where=sa.text("kind = 'collection_batch'"),
    )
    op.add_column(
        "job_run", sa.Column("batch_evidence_id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.add_column("job_run", sa.Column("batch_digest", sa.String(64), nullable=True))
    op.create_check_constraint(
        "ck_job_run_collection_batch",
        "job_run",
        "(batch_evidence_id IS NULL AND batch_digest IS NULL) OR "
        "(batch_evidence_id IS NOT NULL AND batch_digest ~ '^[0-9a-f]{64}$' "
        "AND status = 'succeeded' AND job_type = 'fixture_query')",
    )
    op.execute(
        """
        CREATE FUNCTION cdos_job_run_batch_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          IF (NEW.batch_evidence_id IS DISTINCT FROM OLD.batch_evidence_id
              OR NEW.batch_digest IS DISTINCT FROM OLD.batch_digest)
             AND NOT (OLD.batch_evidence_id IS NULL
                      AND OLD.status = 'running' AND NEW.status = 'succeeded') THEN
            RAISE EXCEPTION 'job collection batch reference is immutable' USING ERRCODE = '42501';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_job_run_batch_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER job_run_batch_guard BEFORE UPDATE ON job_run "
        "FOR EACH ROW EXECUTE FUNCTION cdos_job_run_batch_guard()"
    )


def downgrade() -> None:
    # Evaluation-only reversal; collection batch rows must be cleared first.
    op.execute("DROP TRIGGER job_run_batch_guard ON job_run")
    op.execute("DROP FUNCTION cdos_job_run_batch_guard()")
    op.drop_constraint("ck_job_run_collection_batch", "job_run", type_="check")
    op.drop_column("job_run", "batch_digest")
    op.drop_column("job_run", "batch_evidence_id")
    op.drop_index("uq_evidence_record_collection_batch_job", table_name="evidence_record")
    _set_checks(with_batch=False)
