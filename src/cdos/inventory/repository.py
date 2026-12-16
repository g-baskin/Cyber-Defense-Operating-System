"""SQL access for one tenant transaction; RLS enforces the same tenant in the database."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, insert, select, text, tuple_, update
from sqlalchemy.engine import Connection

from cdos.inventory.models import (
    OwnerHistoryEntry,
    OwnerRecord,
    Resolution,
    SourceFilter,
    SourceRecord,
    display_name_key,
)
from cdos.persistence.schema import source_instance, source_owner, source_owner_history

_SOURCE_COLUMNS = [c for c in source_instance.c if c.name != "display_name_key"]


class SourceInventoryRepository:
    def __init__(self, connection: Connection, tenant_id: UUID) -> None:
        self._connection = connection
        self._tenant_id = tenant_id

    def lock_name(self, display_name: str) -> None:
        """Serialize registrations sharing a collision key so ambiguity cannot be raced."""
        self._connection.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"{self._tenant_id}:{display_name_key(display_name)}"},
        )

    def insert_owner(self, owner: OwnerRecord) -> None:
        self._connection.execute(insert(source_owner).values(**owner.model_dump()))

    def owner_label_exists(self, owner_label: str) -> bool:
        return (
            self._connection.scalar(
                select(func.count())
                .select_from(source_owner)
                .where(source_owner.c.owner_label == owner_label)
            )
            or 0
        ) > 0

    def owner_exists(self, owner_id: UUID) -> bool:
        return (
            self._connection.scalar(
                select(func.count())
                .select_from(source_owner)
                .where(source_owner.c.owner_id == owner_id)
            )
            or 0
        ) > 0

    def get(self, source_id: UUID, *, lock: bool = False) -> SourceRecord | None:
        statement = select(*_SOURCE_COLUMNS).where(source_instance.c.source_id == source_id)
        if lock:
            statement = statement.with_for_update()
        row = self._connection.execute(statement).first()
        return None if row is None else SourceRecord.model_validate(dict(row._mapping))

    def same_name(self, display_name: str) -> list[SourceRecord]:
        rows = self._connection.execute(
            select(*_SOURCE_COLUMNS)
            .where(source_instance.c.display_name_key == display_name_key(display_name))
            .order_by(source_instance.c.source_id)
            .with_for_update()
        )
        return [SourceRecord.model_validate(dict(row._mapping)) for row in rows]

    def discovery_key_exists(self, discovery_key: str) -> bool:
        return (
            self._connection.scalar(
                select(func.count())
                .select_from(source_instance)
                .where(source_instance.c.discovery_key == discovery_key)
            )
            or 0
        ) > 0

    def insert(self, record: SourceRecord) -> None:
        values = record.model_dump()
        values["display_name_key"] = display_name_key(record.display_name)
        self._connection.execute(insert(source_instance).values(**values))

    def update(self, record: SourceRecord, now: datetime, **changes: Any) -> SourceRecord:
        updated = SourceRecord.model_validate(
            {
                **record.model_dump(),
                **changes,
                "row_version": record.row_version + 1,
                "updated_at": now,
            }
        )
        result = self._connection.execute(
            update(source_instance)
            .where(source_instance.c.source_id == record.source_id)
            .where(source_instance.c.row_version == record.row_version)
            .values(**updated.model_dump(exclude={"tenant_id", "source_id", "created_at"}))
        )
        if result.rowcount != 1:
            raise RuntimeError("concurrent source update")
        return updated

    def page(
        self, after: UUID | None, limit: int, filters: SourceFilter | None = None
    ) -> list[SourceRecord]:
        statement = select(*_SOURCE_COLUMNS).order_by(source_instance.c.source_id).limit(limit)
        if after is not None:
            statement = statement.where(source_instance.c.source_id > after)
        if filters is not None:
            for name in ("eligibility", "owner_status", "resolution", "source_format"):
                value = getattr(filters, name)
                if value is not None:
                    statement = statement.where(source_instance.c[name] == value.value)
        return [
            SourceRecord.model_validate(dict(row._mapping))
            for row in self._connection.execute(statement)
        ]

    def exportable_batch(
        self,
        *,
        approved_profiles: frozenset[tuple[str, int]],
        environments: frozenset[str],
        after: UUID | None,
        limit: int,
    ) -> list[SourceRecord]:
        """Resolved, eligible, in-scope rows on an approved profile revision, keyset-paged.

        Filtering happens in SQL before the batch limit, so withdrawn or out-of-scope rows never
        consume the caller's budget.
        """
        if not approved_profiles or not environments:
            return []
        statement = (
            select(*_SOURCE_COLUMNS)
            .where(source_instance.c.resolution == Resolution.RESOLVED.value)
            .where(source_instance.c.eligibility == "eligible")
            .where(source_instance.c.environment.in_(sorted(environments)))
            .where(
                tuple_(source_instance.c.profile_id, source_instance.c.profile_revision).in_(
                    sorted(approved_profiles)
                )
            )
            .order_by(source_instance.c.source_id)
            .limit(limit)
        )
        if after is not None:
            statement = statement.where(source_instance.c.source_id > after)
        return [
            SourceRecord.model_validate(dict(row._mapping))
            for row in self._connection.execute(statement)
        ]

    def history(self, source_id: UUID) -> list[OwnerHistoryEntry]:
        rows = self._connection.execute(
            select(source_owner_history)
            .where(source_owner_history.c.source_id == source_id)
            .order_by(source_owner_history.c.sequence)
        )
        return [OwnerHistoryEntry.model_validate(dict(row._mapping)) for row in rows]

    def append_history(self, entry: OwnerHistoryEntry) -> None:
        self._connection.execute(insert(source_owner_history).values(**entry.model_dump()))

    def next_sequence(self, source_id: UUID) -> int:
        current = self._connection.scalar(
            select(func.max(source_owner_history.c.sequence)).where(
                source_owner_history.c.source_id == source_id
            )
        )
        return int(current or 0) + 1
