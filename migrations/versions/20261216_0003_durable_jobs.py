"""Create tenant-scoped durable job records and the transactional job audit append path.

Revision ID: 20261216_0003
Revises: 20261215_0002
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0003"
down_revision = "20261215_0002"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
_AUDIT_FUNCTION_SIGNATURE = (
    "cdos_append_job_audit(uuid, uuid, uuid, uuid, integer, uuid, uuid, uuid, uuid, "
    "text, text, text, text, uuid, text, text, text, timestamptz, text, text)"
)


def upgrade() -> None:
    op.create_table(
        "job_run",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("job_type", sa.String(30), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("idempotency_key", sa.String(64), nullable=False),
        sa.Column("parameters", postgresql.JSONB(), nullable=False),
        sa.Column("parameters_digest", sa.String(64), nullable=False),
        sa.Column("policy_version", sa.String(30), nullable=False),
        sa.Column("catalog_version", sa.String(40), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("fencing_token", sa.BigInteger(), nullable=False),
        sa.Column("lease_owner", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("error_code", sa.String(40), nullable=True),
        sa.Column("submitter_actor_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("submitter_membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("submitter_membership_version", sa.Integer(), nullable=False),
        sa.Column("submitter_session_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("submitter_roles", postgresql.ARRAY(sa.String(30)), nullable=False),
        sa.Column("submitter_purpose", sa.String(200), nullable=False),
        sa.Column("submitter_issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("submitter_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "job_id", name="pk_job_run"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_job_run_idempotency"),
        sa.CheckConstraint(
            "job_type IN ('synthetic_noop', 'fixture_query')", name="ck_job_run_type"
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'leased', 'running', 'succeeded', 'failed', 'cancelled', "
            "'timed_out')",
            name="ck_job_run_status",
        ),
        sa.CheckConstraint(
            "idempotency_key ~ '^[A-Za-z0-9_-]{8,64}$'", name="ck_job_run_idempotency_key"
        ),
        sa.CheckConstraint(
            "jsonb_typeof(parameters) = 'object' AND octet_length(parameters::text) <= 16384",
            name="ck_job_run_parameters_bounded",
        ),
        sa.CheckConstraint(
            "parameters_digest ~ '^[0-9a-f]{64}$'", name="ck_job_run_parameters_digest"
        ),
        sa.CheckConstraint(
            "max_attempts BETWEEN 1 AND 2 AND attempt_count BETWEEN 0 AND max_attempts",
            name="ck_job_run_attempts",
        ),
        sa.CheckConstraint("fencing_token >= 0", name="ck_job_run_fencing_token"),
        sa.CheckConstraint(
            "(status IN ('leased', 'running') AND lease_owner IS NOT NULL "
            "AND lease_expires_at IS NOT NULL) OR (status NOT IN ('leased', 'running') "
            "AND lease_owner IS NULL AND lease_expires_at IS NULL)",
            name="ck_job_run_lease",
        ),
        sa.CheckConstraint(
            "error_code IS NULL OR error_code IN ('executor_failed', 'executor_timeout', "
            "'result_rejected', 'lease_expired', 'deadline_exceeded', "
            "'authorization_revoked', 'version_changed')",
            name="ck_job_run_error_code",
        ),
        sa.CheckConstraint(
            "status <> 'succeeded' OR error_code IS NULL", name="ck_job_run_success_error"
        ),
        sa.CheckConstraint(
            "deadline_at > created_at AND deadline_at <= created_at + interval '30 seconds'",
            name="ck_job_run_deadline",
        ),
        sa.CheckConstraint(
            "submitter_membership_version > 0 AND cardinality(submitter_roles) BETWEEN 1 AND 5",
            name="ck_job_run_submitter",
        ),
    )
    op.create_index("ix_job_run_tenant_status", "job_run", ["tenant_id", "status", "created_at"])

    op.execute("ALTER TABLE job_run ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE job_run FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY job_run_tenant_isolation ON job_run "
        f"USING ({_TENANT_EXPRESSION}) WITH CHECK ({_TENANT_EXPRESSION})"
    )
    op.execute("REVOKE ALL ON job_run FROM PUBLIC, cdos_audit_append")
    # Job records are retained: no DELETE or TRUNCATE for the runtime role.
    op.execute("GRANT SELECT, INSERT, UPDATE ON job_run TO cdos_runtime")

    # Defense in depth: identity, parameters, versions and deadline are immutable after submit;
    # fencing token and attempt count never decrease; succeeded/cancelled are final.
    op.execute(
        """
        CREATE FUNCTION cdos_job_run_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
        BEGIN
          IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
             OR NEW.job_id IS DISTINCT FROM OLD.job_id
             OR NEW.job_type IS DISTINCT FROM OLD.job_type
             OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
             OR NEW.parameters IS DISTINCT FROM OLD.parameters
             OR NEW.parameters_digest IS DISTINCT FROM OLD.parameters_digest
             OR NEW.policy_version IS DISTINCT FROM OLD.policy_version
             OR NEW.catalog_version IS DISTINCT FROM OLD.catalog_version
             OR NEW.max_attempts IS DISTINCT FROM OLD.max_attempts
             OR NEW.deadline_at IS DISTINCT FROM OLD.deadline_at
             OR NEW.created_at IS DISTINCT FROM OLD.created_at
             OR NEW.submitter_actor_id IS DISTINCT FROM OLD.submitter_actor_id
             OR NEW.submitter_membership_id IS DISTINCT FROM OLD.submitter_membership_id
             OR NEW.submitter_membership_version IS DISTINCT FROM OLD.submitter_membership_version
             OR NEW.submitter_session_id IS DISTINCT FROM OLD.submitter_session_id
             OR NEW.submitter_roles IS DISTINCT FROM OLD.submitter_roles
             OR NEW.submitter_purpose IS DISTINCT FROM OLD.submitter_purpose
             OR NEW.submitter_issued_at IS DISTINCT FROM OLD.submitter_issued_at
             OR NEW.submitter_expires_at IS DISTINCT FROM OLD.submitter_expires_at THEN
            RAISE EXCEPTION 'immutable job field' USING ERRCODE = '42501';
          END IF;
          IF NEW.fencing_token < OLD.fencing_token OR NEW.attempt_count < OLD.attempt_count THEN
            RAISE EXCEPTION 'job counters are monotonic' USING ERRCODE = '42501';
          END IF;
          IF OLD.status IN ('succeeded', 'cancelled') AND NEW.status IS DISTINCT FROM OLD.status
          THEN
            RAISE EXCEPTION 'job is final' USING ERRCODE = '42501';
          END IF;
          RETURN NEW;
        END
        $fn$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_job_run_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER job_run_guard BEFORE UPDATE ON job_run "
        "FOR EACH ROW EXECUTE FUNCTION cdos_job_run_guard()"
    )

    # Transactional job audit: the runtime role gets EXECUTE on one narrow definer function,
    # never a table privilege on audit_event. The function is owned by the schema owner, appends
    # only job (or redacted) records for the transaction's own tenant, and runs in the caller's
    # transaction so a failed audit insert rolls back the job transition.
    op.execute(
        "CREATE POLICY audit_event_job_transition_append ON audit_event FOR INSERT "
        "TO cdos_schema_owner WITH CHECK ("
        f"{_TENANT_EXPRESSION} AND resource_type IN ('job', 'redacted'))"
    )
    op.execute(
        """
        CREATE FUNCTION cdos_append_job_audit(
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
            RAISE EXCEPTION 'job audit tenant scope' USING ERRCODE = '42501';
          END IF;
          IF p_resource_type NOT IN ('job', 'redacted') THEN
            RAISE EXCEPTION 'job audit resource scope' USING ERRCODE = '42501';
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
    # Evaluation-only migration reversal; audit rows written by jobs are retained.
    op.execute(f"DROP FUNCTION {_AUDIT_FUNCTION_SIGNATURE}")
    op.execute("DROP POLICY audit_event_job_transition_append ON audit_event")
    op.drop_table("job_run")
    op.execute("DROP FUNCTION cdos_job_run_guard()")
