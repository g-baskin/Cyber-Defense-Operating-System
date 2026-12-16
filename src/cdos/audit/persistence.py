from sqlalchemy import Engine, insert, text

from cdos.audit.service import AuditRecord
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import audit_event


class PostgresAuditAppender:
    """Use an independently configured INSERT-only connection, not the runtime role."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def append(self, record: AuditRecord) -> None:
        record = AuditRecord.model_validate(record.model_dump())
        with tenant_transaction(self._engine, record.tenant_id) as connection:
            if connection.scalar(text("SELECT current_user")) != "cdos_audit_append":
                raise RuntimeError("audit appender requires its dedicated database role")
            connection.execute(
                insert(audit_event).values(**record.model_dump(), record_digest=record.digest())
            )
