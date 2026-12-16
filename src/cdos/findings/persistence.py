"""PostgreSQL tables and repository for findings and append-only status events."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy import (
    Column,
    DateTime,
    Engine,
    Integer,
    MetaData,
    String,
    Table,
    select,
)
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.engine import Connection

from cdos.evidence.models import sha256_hex
from cdos.findings.models import Finding, FindingView, StatusEvent
from cdos.persistence.database import tenant_transaction

metadata = MetaData()

finding = Table(
    "finding",
    metadata,
    Column("tenant_id", PgUUID(as_uuid=True), primary_key=True),
    Column("finding_id", PgUUID(as_uuid=True), primary_key=True),
    Column("kind", String(40), nullable=False),
    Column("severity", String(10), nullable=False),
    Column("source_id", PgUUID(as_uuid=True), nullable=True),
    Column("window_start", DateTime(timezone=True), nullable=False),
    Column("window_end", DateTime(timezone=True), nullable=False),
    Column("reference_time", DateTime(timezone=True), nullable=False),
    Column("content", JSONB, nullable=False),
    Column("content_digest", String(64), nullable=False),
    Column("recorded_by", PgUUID(as_uuid=True), nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False),
)

finding_status_event = Table(
    "finding_status_event",
    metadata,
    Column("tenant_id", PgUUID(as_uuid=True), primary_key=True),
    Column("finding_id", PgUUID(as_uuid=True), primary_key=True),
    Column("sequence", Integer, primary_key=True),
    Column("from_status", String(20), nullable=False),
    Column("to_status", String(20), nullable=False),
    Column("reason", String(40), nullable=False),
    Column("note", String(200), nullable=True),
    Column("evidence_id", PgUUID(as_uuid=True), nullable=True),
    Column("actor_id", PgUUID(as_uuid=True), nullable=False),
    Column("membership_id", PgUUID(as_uuid=True), nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False),
)


class FindingRepository(Protocol):
    def transaction(self, tenant_id: UUID) -> AbstractContextManager[Any]: ...

    def insert_findings(
        self, context: Any, findings: Sequence[Finding], actor_id: UUID, at: datetime
    ) -> None: ...

    def append_event(self, context: Any, event: StatusEvent) -> None: ...

    def load(self, tenant_id: UUID, finding_ids: Sequence[UUID] | None) -> tuple[FindingView, ...]:
        """Tenant's findings (all when ``finding_ids`` is None) with ordered status events."""
        ...


class PostgresFindingRepository:
    """Runtime-role access under transaction-local tenant context and forced RLS."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    @contextmanager
    def transaction(self, tenant_id: UUID) -> Iterator[Connection]:
        with tenant_transaction(self._engine, tenant_id) as connection:
            yield connection

    def insert_findings(
        self, context: Any, findings: Sequence[Finding], actor_id: UUID, at: datetime
    ) -> None:
        connection: Connection = context
        for item in findings:
            content = item.model_dump(mode="json")
            connection.execute(
                insert(finding)
                .values(
                    tenant_id=item.tenant_id,
                    finding_id=item.finding_id,
                    kind=item.kind.value,
                    severity=item.severity.value,
                    source_id=item.source_id,
                    window_start=item.window_start,
                    window_end=item.window_end,
                    reference_time=item.reference_time,
                    content=content,
                    content_digest=sha256_hex(content),
                    recorded_by=actor_id,
                    recorded_at=at,
                )
                # Content-derived IDs: an existing row is the same finding (first sealing kept).
                .on_conflict_do_nothing(index_elements=["tenant_id", "finding_id"])
            )

    def append_event(self, context: Any, event: StatusEvent) -> None:
        connection: Connection = context
        if event.redacted:
            raise ValueError("redacted read views are never persisted")
        values = event.model_dump(exclude={"redacted"})
        for key in ("from_status", "to_status", "reason"):
            values[key] = values[key].value
        connection.execute(finding_status_event.insert().values(**values))

    def load(self, tenant_id: UUID, finding_ids: Sequence[UUID] | None) -> tuple[FindingView, ...]:
        with tenant_transaction(self._engine, tenant_id) as connection:
            query = select(finding.c.content).order_by(finding.c.finding_id)
            events = select(finding_status_event).order_by(
                finding_status_event.c.finding_id, finding_status_event.c.sequence
            )
            if finding_ids is not None:
                query = query.where(finding.c.finding_id.in_(list(finding_ids)))
                events = events.where(finding_status_event.c.finding_id.in_(list(finding_ids)))
            findings = [Finding.model_validate(row.content) for row in connection.execute(query)]
            by_finding: dict[UUID, list[StatusEvent]] = {}
            for row in connection.execute(events):
                by_finding.setdefault(row.finding_id, []).append(
                    StatusEvent.model_validate(dict(row._mapping))
                )
        return tuple(
            FindingView(finding=f, events=tuple(by_finding.get(f.finding_id, ()))) for f in findings
        )
