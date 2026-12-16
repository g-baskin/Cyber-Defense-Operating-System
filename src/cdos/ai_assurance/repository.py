"""SQL access for one tenant transaction; forced RLS enforces the same tenant in PostgreSQL."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import and_, insert, select, tuple_, update
from sqlalchemy.engine import Connection

from cdos.ai_assurance.inventory import AIAssetVersion, AssetKind, Relation, RelationType
from cdos.persistence.schema import ai_asset, ai_asset_relation, ai_asset_version


class AIInventoryRepository:
    def __init__(self, connection: Connection, tenant_id: UUID) -> None:
        self._connection = connection
        self._tenant_id = tenant_id

    def insert_head(self, asset_id: UUID, kind: AssetKind, now: datetime) -> None:
        self._connection.execute(
            insert(ai_asset).values(
                tenant_id=self._tenant_id,
                asset_id=asset_id,
                kind=kind.value,
                current_version=1,
                created_at=now,
                updated_at=now,
            )
        )

    def lock_head(self, asset_id: UUID) -> tuple[AssetKind, int] | None:
        row = self._connection.execute(
            select(ai_asset.c.kind, ai_asset.c.current_version)
            .where(ai_asset.c.asset_id == asset_id)
            .with_for_update()
        ).first()
        return None if row is None else (AssetKind(row.kind), int(row.current_version))

    def kind_of(self, asset_id: UUID) -> AssetKind | None:
        kind = self._connection.scalar(
            select(ai_asset.c.kind).where(ai_asset.c.asset_id == asset_id)
        )
        return None if kind is None else AssetKind(kind)

    def advance_head(self, asset_id: UUID, version: int, now: datetime) -> None:
        result = self._connection.execute(
            update(ai_asset)
            .where(ai_asset.c.asset_id == asset_id)
            .where(ai_asset.c.current_version == version - 1)
            .values(current_version=version, updated_at=now)
        )
        if result.rowcount != 1:
            raise RuntimeError("concurrent AI inventory update")

    def insert_version(self, record: AIAssetVersion) -> None:
        """Insert a new version and its relations together; there is no separate relation write.

        The database also refuses relation rows for any version not created by the current
        transaction (migration 20261216_0008 relation guard).
        """
        values = record.model_dump(mode="json", exclude={"relations"})
        for key in ("tenant_id", "asset_id", "recorded_by", "request_id"):
            values[key] = getattr(record, key)
        values["recorded_at"] = record.recorded_at
        self._connection.execute(insert(ai_asset_version).values(**values))
        if record.relations:
            self._connection.execute(
                insert(ai_asset_relation),
                [
                    {
                        "tenant_id": record.tenant_id,
                        "asset_id": record.asset_id,
                        "version": record.version,
                        "relation": relation.relation.value,
                        "target_asset_id": relation.target_asset_id,
                    }
                    for relation in record.relations
                ],
            )

    def _relations(self, keys: list[tuple[UUID, int]]) -> dict[tuple[UUID, int], list[Relation]]:
        found: dict[tuple[UUID, int], list[Relation]] = {key: [] for key in keys}
        if not keys:
            return found
        rows = self._connection.execute(
            select(ai_asset_relation)
            .where(tuple_(ai_asset_relation.c.asset_id, ai_asset_relation.c.version).in_(keys))
            .order_by(ai_asset_relation.c.relation, ai_asset_relation.c.target_asset_id)
        )
        for row in rows:
            found[(row.asset_id, row.version)].append(
                Relation(relation=RelationType(row.relation), target_asset_id=row.target_asset_id)
            )
        return found

    def _records(self, rows: list[Any]) -> list[AIAssetVersion]:
        relations = self._relations([(row.asset_id, row.version) for row in rows])
        return [
            AIAssetVersion.model_validate(
                {**dict(row._mapping), "relations": relations[(row.asset_id, row.version)]}
            )
            for row in rows
        ]

    def get(self, asset_id: UUID, version: int | None = None) -> AIAssetVersion | None:
        statement = select(ai_asset_version).where(ai_asset_version.c.asset_id == asset_id)
        if version is None:
            statement = statement.join(
                ai_asset,
                and_(
                    ai_asset.c.tenant_id == ai_asset_version.c.tenant_id,
                    ai_asset.c.asset_id == ai_asset_version.c.asset_id,
                    ai_asset.c.current_version == ai_asset_version.c.version,
                ),
            )
        else:
            statement = statement.where(ai_asset_version.c.version == version)
        rows = list(self._connection.execute(statement))
        records = self._records(rows)
        return records[0] if records else None

    def history(self, asset_id: UUID) -> list[AIAssetVersion]:
        rows = list(
            self._connection.execute(
                select(ai_asset_version)
                .where(ai_asset_version.c.asset_id == asset_id)
                .order_by(ai_asset_version.c.version)
            )
        )
        return self._records(rows)

    def page(self, kind: AssetKind | None, after: UUID | None, limit: int) -> list[AIAssetVersion]:
        statement = (
            select(ai_asset_version)
            .join(
                ai_asset,
                and_(
                    ai_asset.c.tenant_id == ai_asset_version.c.tenant_id,
                    ai_asset.c.asset_id == ai_asset_version.c.asset_id,
                    ai_asset.c.current_version == ai_asset_version.c.version,
                ),
            )
            .order_by(ai_asset_version.c.asset_id)
            .limit(limit)
        )
        if kind is not None:
            statement = statement.where(ai_asset.c.kind == kind.value)
        if after is not None:
            statement = statement.where(ai_asset_version.c.asset_id > after)
        return self._records(list(self._connection.execute(statement)))
