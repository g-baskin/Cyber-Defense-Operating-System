"""Create tenant-scoped, immutable sealed evidence records (ENG-008).

Revision ID: 20261216_0005
Revises: 20261216_0004
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20261216_0005"
down_revision = "20261216_0004"
branch_labels = None
depends_on = None

_TENANT_EXPRESSION = "tenant_id = NULLIF(current_setting('cdos.tenant_id', true), '')::uuid"
# Defense-in-depth ceiling only. The authoritative bound is the 16 KiB canonical-JSON check in
# cdos.evidence.models (MAX_CONTENT_BYTES). jsonb::text renders ", " and ": " separators, so
# content at the canonical limit can exceed 16 KiB here; 2x the canonical limit covers that
# spacing overhead (at most two extra bytes per separator) while still rejecting oversized rows.
_CONTENT_DB_CEILING_BYTES = 32768


def upgrade() -> None:
    op.create_table(
        "evidence_record",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("supersedes_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("classification", sa.String(15), nullable=False),
        sa.Column("job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("profile_version", sa.String(40), nullable=False),
        sa.Column("mapping_version", sa.String(40), nullable=False),
        sa.Column("schema_version", sa.String(40), nullable=False),
        sa.Column("source_ref", sa.String(200), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("redaction_state", sa.String(15), nullable=False),
        sa.Column("redaction_ruleset", sa.String(40), nullable=True),
        sa.Column("redactions", postgresql.JSONB(), nullable=False),
        sa.Column("legal_hold", sa.Boolean(), nullable=False),
        sa.Column("retention_class", sa.String(20), nullable=False),
        sa.Column("content", postgresql.JSONB(), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("sealed_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sealed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("record_digest", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "evidence_id", name="pk_evidence_record"),
        # A record can be superseded at most once: corrections form a linear version chain.
        sa.UniqueConstraint("tenant_id", "supersedes_id", name="uq_evidence_record_supersedes"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "supersedes_id"],
            ["evidence_record.tenant_id", "evidence_record.evidence_id"],
            name="fk_evidence_record_supersedes_tenant",
        ),
        sa.CheckConstraint(
            "kind IN ('query_result_summary', 'normalized_event_sample', 'assessment_output', "
            "'report', 'ai_inventory_snapshot')",
            name="ck_evidence_record_kind",
        ),
        sa.CheckConstraint(
            "classification IN ('public', 'internal', 'confidential', 'restricted')",
            name="ck_evidence_record_classification",
        ),
        sa.CheckConstraint(
            "retention_class IN ('eval_30d', 'eval_90d', 'eval_365d')",
            name="ck_evidence_record_retention",
        ),
        sa.CheckConstraint(
            "(redaction_state = 'redacted' AND redaction_ruleset IS NOT NULL) OR "
            "(redaction_state = 'not_redacted' AND redaction_ruleset IS NULL)",
            name="ck_evidence_record_redaction",
        ),
        sa.CheckConstraint(
            "version >= 1 AND ((version = 1) = (supersedes_id IS NULL))",
            name="ck_evidence_record_version",
        ),
        sa.CheckConstraint(
            "window_end > window_start AND window_end - window_start <= interval '31 days'",
            name="ck_evidence_record_window",
        ),
        sa.CheckConstraint("length(source_ref) > 0", name="ck_evidence_record_source_ref"),
        sa.CheckConstraint(
            "jsonb_typeof(content) = 'object' AND "
            f"octet_length(content::text) <= {_CONTENT_DB_CEILING_BYTES}",
            name="ck_evidence_record_content_bounded",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(redactions) = 'array' AND jsonb_array_length(redactions) <= 500",
            name="ck_evidence_record_redactions",
        ),
        sa.CheckConstraint(
            "content_digest ~ '^[0-9a-f]{64}$' AND record_digest ~ '^[0-9a-f]{64}$'",
            name="ck_evidence_record_digests",
        ),
    )
    op.create_index("ix_evidence_record_job", "evidence_record", ["tenant_id", "job_id"])

    op.execute("ALTER TABLE evidence_record ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE evidence_record FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY evidence_record_tenant_isolation ON evidence_record "
        f"USING ({_TENANT_EXPRESSION}) WITH CHECK ({_TENANT_EXPRESSION})"
    )
    # Evidence and audit access are separated: the audit role gets nothing here, and the
    # runtime role (which reads evidence) still has no privilege on audit_event.
    op.execute("REVOKE ALL ON evidence_record FROM PUBLIC, cdos_audit_append")
    # Sealed evidence is append-only for the runtime role: no UPDATE, DELETE or TRUNCATE.
    op.execute("GRANT SELECT, INSERT ON evidence_record TO cdos_runtime")

    # Defense in depth: sealed rows are immutable for every role that fires triggers, and a new
    # version must directly follow its same-tenant, same-kind predecessor.
    op.execute(
        """
        CREATE FUNCTION cdos_evidence_record_guard() RETURNS trigger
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
    )
    op.execute("REVOKE ALL ON FUNCTION cdos_evidence_record_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER evidence_record_guard BEFORE INSERT OR UPDATE OR DELETE "
        "ON evidence_record FOR EACH ROW EXECUTE FUNCTION cdos_evidence_record_guard()"
    )


def downgrade() -> None:
    # Evaluation-only migration reversal; production retention/deletion is not authorized.
    op.drop_table("evidence_record")
    op.execute("DROP FUNCTION cdos_evidence_record_guard()")
