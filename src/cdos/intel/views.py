"""Stored and API read shapes for intel indicators and matches (ENG-041)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict

from cdos.intel.correlate import IndicatorMatch
from cdos.intel.models import IndicatorFeed, IndicatorType, indicator_digest

_MATCH_NAMESPACE = UUID("7b2e41c0-3f5a-5d8e-9a61-0e41c0de0041")


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class IndicatorView(_Frozen):
    tenant_id: UUID
    feed_id: str
    feed_version: str
    indicator_id: str
    indicator_digest: str
    feed_revision: int
    feed_digest: str
    indicator_type: IndicatorType
    value: str
    confidence: int
    valid_from: AwareDatetime
    valid_until: AwareDatetime
    source: dict[str, Any]
    description: str
    recorded_at: AwareDatetime


class MatchView(_Frozen):
    tenant_id: UUID
    match_id: UUID
    kind: Literal["matched_indicator"]
    record_ref: str
    feed_id: str
    feed_version: str
    indicator_id: str
    indicator_digest: str
    feed_revision: int
    indicator_type: IndicatorType
    field_path: str
    base_confidence: int
    decayed_confidence: int
    evaluated_at: AwareDatetime
    summary: str
    recorded_at: AwareDatetime


def indicator_rows(feed: IndicatorFeed, tenant_id: UUID, at: datetime) -> tuple[IndicatorView, ...]:
    return tuple(
        IndicatorView(
            tenant_id=tenant_id,
            feed_id=feed.feed_id,
            feed_version=feed.version,
            indicator_id=item.indicator_id,
            indicator_digest=indicator_digest(item),
            feed_revision=feed.revision,
            feed_digest=feed.content_digest,
            indicator_type=item.type,
            value=item.value,
            confidence=item.confidence,
            valid_from=item.valid_from,
            valid_until=item.valid_until,
            source=item.source.model_dump(mode="json") if item.source else {},
            description=item.description,
            recorded_at=at,
        )
        for item in feed.indicators
    )


def match_id(tenant_id: UUID, match: IndicatorMatch) -> UUID:
    key = "|".join(
        (
            str(tenant_id),
            match.record_ref,
            match.feed_id,
            match.feed_version,
            match.indicator_id,
            match.indicator_digest,
            match.field_path,
            match.evaluated_at.isoformat(),
        )
    )
    return uuid.uuid5(_MATCH_NAMESPACE, key)


def match_row(tenant_id: UUID, match: IndicatorMatch, at: datetime) -> MatchView:
    return MatchView(
        tenant_id=tenant_id,
        match_id=match_id(tenant_id, match),
        recorded_at=at,
        **match.model_dump(),
    )
