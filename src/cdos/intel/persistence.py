"""PostgreSQL tables and repository for intel indicators and append-only matches (ENG-041)."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy import Column, DateTime, Engine, Integer, MetaData, String, Table, select
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.engine import Connection

from cdos.intel.models import IntelError, IntelErrorCode
from cdos.intel.views import IndicatorView, MatchView
from cdos.persistence.database import tenant_transaction

metadata = MetaData()

intel_indicator = Table(
    "intel_indicator",
    metadata,
    Column("tenant_id", PgUUID(as_uuid=True), primary_key=True),
    Column("feed_id", String(64), primary_key=True),
    Column("feed_version", String(20), primary_key=True),
    Column("indicator_id", String(10), primary_key=True),
    Column("indicator_digest", String(64), nullable=False),
    Column("feed_revision", Integer, nullable=False),
    Column("feed_digest", String(64), nullable=False),
    Column("indicator_type", String(10), nullable=False),
    Column("value", String(500), nullable=False),
    Column("confidence", Integer, nullable=False),
    Column("valid_from", DateTime(timezone=True), nullable=False),
    Column("valid_until", DateTime(timezone=True), nullable=False),
    Column("source", JSONB, nullable=False),
    Column("description", String(300), nullable=False),
    Column("recorded_by", PgUUID(as_uuid=True), nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False),
)

intel_match = Table(
    "intel_match",
    metadata,
    Column("tenant_id", PgUUID(as_uuid=True), primary_key=True),
    Column("match_id", PgUUID(as_uuid=True), primary_key=True),
    Column("kind", String(20), nullable=False),
    Column("record_ref", String(200), nullable=False),
    Column("feed_id", String(64), nullable=False),
    Column("feed_version", String(20), nullable=False),
    Column("indicator_id", String(10), nullable=False),
    Column("indicator_digest", String(64), nullable=False),
    Column("feed_revision", Integer, nullable=False),
    Column("indicator_type", String(10), nullable=False),
    Column("field_path", String(60), nullable=False),
    Column("base_confidence", Integer, nullable=False),
    Column("decayed_confidence", Integer, nullable=False),
    Column("evaluated_at", DateTime(timezone=True), nullable=False),
    Column("summary", String(300), nullable=False),
    Column("recorded_by", PgUUID(as_uuid=True), nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False),
)

_INDICATOR_FIELDS = tuple(c.name for c in intel_indicator.c if c.name not in {"recorded_by"})
_MATCH_FIELDS = tuple(c.name for c in intel_match.c if c.name not in {"recorded_by"})


class IntelRepository(Protocol):
    def transaction(self, tenant_id: UUID) -> AbstractContextManager[Any]: ...

    def insert_indicators(
        self, context: Any, rows: Sequence[IndicatorView], actor_id: UUID
    ) -> None: ...

    def insert_matches(self, context: Any, rows: Sequence[MatchView], actor_id: UUID) -> None: ...

    def indicators(self, tenant_id: UUID) -> tuple[IndicatorView, ...]: ...

    def matches(self, tenant_id: UUID, match_id: UUID | None) -> tuple[MatchView, ...]: ...


class PostgresIntelRepository:
    """Runtime-role access under transaction-local tenant context and forced RLS."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    @contextmanager
    def transaction(self, tenant_id: UUID) -> Iterator[Connection]:
        with tenant_transaction(self._engine, tenant_id) as connection:
            yield connection

    def insert_indicators(
        self, context: Any, rows: Sequence[IndicatorView], actor_id: UUID
    ) -> None:
        """Insert new indicators; an identical re-import is a no-op.

        The same (feed, version, indicator) with different content is an ``indicator_conflict``
        and aborts the whole import (the caller's transaction rolls back).
        """
        connection: Connection = context
        for row in rows:
            inserted = connection.execute(
                insert(intel_indicator)
                .values(**row.model_dump(mode="python") | {"recorded_by": actor_id})
                .on_conflict_do_nothing(
                    index_elements=["tenant_id", "feed_id", "feed_version", "indicator_id"]
                )
                .returning(intel_indicator.c.indicator_id)
            ).first()
            if inserted is not None:
                continue
            stored = connection.execute(
                select(intel_indicator.c.indicator_digest).where(
                    intel_indicator.c.tenant_id == row.tenant_id,
                    intel_indicator.c.feed_id == row.feed_id,
                    intel_indicator.c.feed_version == row.feed_version,
                    intel_indicator.c.indicator_id == row.indicator_id,
                )
            ).scalar_one()
            if stored != row.indicator_digest:
                raise IntelError(IntelErrorCode.INDICATOR_CONFLICT, row.indicator_id)

    def insert_matches(self, context: Any, rows: Sequence[MatchView], actor_id: UUID) -> None:
        connection: Connection = context
        for row in rows:
            connection.execute(
                insert(intel_match)
                .values(**row.model_dump(mode="python") | {"recorded_by": actor_id})
                # Content-derived IDs: an existing row is the same observation.
                .on_conflict_do_nothing(index_elements=["tenant_id", "match_id"])
            )

    def indicators(self, tenant_id: UUID) -> tuple[IndicatorView, ...]:
        with tenant_transaction(self._engine, tenant_id) as connection:
            query = select(*(intel_indicator.c[n] for n in _INDICATOR_FIELDS)).order_by(
                intel_indicator.c.feed_id,
                intel_indicator.c.feed_version,
                intel_indicator.c.indicator_id,
            )
            return tuple(
                IndicatorView.model_validate(dict(r._mapping)) for r in connection.execute(query)
            )

    def matches(self, tenant_id: UUID, match_id: UUID | None) -> tuple[MatchView, ...]:
        with tenant_transaction(self._engine, tenant_id) as connection:
            query = select(*(intel_match.c[n] for n in _MATCH_FIELDS)).order_by(
                intel_match.c.match_id
            )
            if match_id is not None:
                query = query.where(intel_match.c.match_id == match_id)
            return tuple(
                MatchView.model_validate(dict(r._mapping)) for r in connection.execute(query)
            )
