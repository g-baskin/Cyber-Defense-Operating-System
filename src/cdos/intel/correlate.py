"""Indicator correlation over normalized OCSF events (ENG-041).

Output is an observation that a field value equals an indicator value: ``matched_indicator``.
It is never a verdict. Each (record, indicator type) pair is reported as ``matched``,
``no_match`` or ``not_evaluated``; a missing field, a quarantined record or the absence of any
active indicator of that type is ``not_evaluated`` (unknown), never ``no_match``.
Indicators outside their validity window at ``evaluated_at`` are ignored.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from enum import StrEnum
from typing import Any, Final, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from cdos.intel.feed import require_approved
from cdos.intel.models import (
    Indicator,
    IndicatorFeed,
    IndicatorType,
    check_wording,
    indicator_digest,
)
from cdos.normalize import NormalizedEvent

SHA256_ALGORITHM_ID: Final = 3  # OCSF fingerprint algorithm_id for SHA-256
FIELD_PATHS: Final[Mapping[IndicatorType, tuple[str, ...]]] = {
    IndicatorType.IP: ("src_endpoint.ip", "dst_endpoint.ip"),
    IndicatorType.DOMAIN: (
        "src_endpoint.hostname",
        "src_endpoint.domain",
        "dst_endpoint.hostname",
        "dst_endpoint.domain",
    ),
    IndicatorType.URL: ("http_request.url.url_string",),
    IndicatorType.SHA256: ("file.hashes",),
}


class Outcome(StrEnum):
    MATCHED = "matched"
    NO_MATCH = "no_match"
    NOT_EVALUATED = "not_evaluated"


class NotEvaluatedReason(StrEnum):
    RECORD_QUARANTINED = "record_quarantined"
    RECORD_UNIDENTIFIED = "record_unidentified"
    FIELD_ABSENT = "field_absent"
    NO_ACTIVE_INDICATORS = "no_active_indicators"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class IndicatorMatch(_Frozen):
    kind: Literal["matched_indicator"] = "matched_indicator"
    record_ref: str = Field(min_length=1, max_length=200)
    feed_id: str
    feed_version: str
    feed_revision: int
    indicator_id: str
    indicator_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    indicator_type: IndicatorType
    field_path: str
    base_confidence: int = Field(ge=0, le=100)
    decayed_confidence: int = Field(ge=0, le=100)
    evaluated_at: AwareDatetime
    summary: str


class Evaluation(_Frozen):
    record_ref: str | None
    indicator_type: IndicatorType
    outcome: Outcome
    reason: NotEvaluatedReason | None = None


class CorrelationReport(_Frozen):
    evaluated_at: AwareDatetime
    matches: tuple[IndicatorMatch, ...]
    evaluations: tuple[Evaluation, ...]


_ABSENT: Final = object()


def _get(event: Mapping[str, Any], path: str) -> object:
    current: object = event
    for part in path.split("."):
        if not isinstance(current, Mapping) or current.get(part) is None:
            return _ABSENT
        current = current[part]
    return current


def _candidates(kind: IndicatorType, path: str, raw: object) -> list[str]:
    if kind is IndicatorType.SHA256:
        if not isinstance(raw, list):
            return []
        return [
            str(h["value"]).lower()
            for h in raw
            if isinstance(h, Mapping)
            and h.get("algorithm_id") == SHA256_ALGORITHM_ID
            and isinstance(h.get("value"), str)
        ]
    if not isinstance(raw, str):
        return []
    if kind is IndicatorType.IP:
        try:
            return [str(ipaddress.ip_address(raw))]
        except ValueError:
            return []
    if kind is IndicatorType.DOMAIN:
        return [raw.lower().rstrip(".")]
    return [raw]


def _summary(item: Indicator, path: str) -> str:
    return check_wording(
        f"Field {path} equals {item.type.value} indicator {item.indicator_id} "
        "(matched indicator; requires analyst review)"
    )


def correlate(
    events: Sequence[NormalizedEvent], feed: IndicatorFeed, evaluated_at: datetime
) -> CorrelationReport:
    require_approved(feed)
    active: dict[IndicatorType, dict[str, Indicator]] = {kind: {} for kind in IndicatorType}
    for item in feed.indicators:
        if item.active_at(evaluated_at):
            active[item.type][item.value] = item
    matches: list[IndicatorMatch] = []
    evaluations: list[Evaluation] = []
    for event in events:
        body = event.ocsf_event
        ref = None
        if event.status == "accepted" and body is not None:
            uid = _get(body, "metadata.original_event_uid")
            ref = uid if isinstance(uid, str) and uid else None
        for kind in IndicatorType:
            evaluations.append(
                _evaluate(event, body, ref, kind, active[kind], feed, evaluated_at, matches)
            )
    return CorrelationReport(
        evaluated_at=evaluated_at, matches=tuple(matches), evaluations=tuple(evaluations)
    )


def _evaluate(
    event: NormalizedEvent,
    body: Mapping[str, Any] | None,
    ref: str | None,
    kind: IndicatorType,
    active: Mapping[str, Indicator],
    feed: IndicatorFeed,
    at: datetime,
    out: list[IndicatorMatch],
) -> Evaluation:
    def unknown(reason: NotEvaluatedReason) -> Evaluation:
        return Evaluation(
            record_ref=ref, indicator_type=kind, outcome=Outcome.NOT_EVALUATED, reason=reason
        )

    if event.status != "accepted" or body is None:
        return unknown(NotEvaluatedReason.RECORD_QUARANTINED)
    if ref is None:
        return unknown(NotEvaluatedReason.RECORD_UNIDENTIFIED)
    if not active:
        return unknown(NotEvaluatedReason.NO_ACTIVE_INDICATORS)
    present = False
    found = False
    for path in FIELD_PATHS[kind]:
        raw = _get(body, path)
        if raw is _ABSENT:
            continue
        present = True
        for value in _unique(_candidates(kind, path, raw)):
            item = active.get(value)
            if item is None:
                continue
            found = True
            out.append(
                IndicatorMatch(
                    record_ref=ref,
                    feed_id=feed.feed_id,
                    feed_version=feed.version,
                    feed_revision=feed.revision,
                    indicator_id=item.indicator_id,
                    indicator_digest=indicator_digest(item),
                    indicator_type=kind,
                    field_path=path,
                    base_confidence=item.confidence,
                    decayed_confidence=item.decayed_confidence(at),
                    evaluated_at=at,
                    summary=_summary(item, path),
                )
            )
    if not present:
        return unknown(NotEvaluatedReason.FIELD_ABSENT)
    return Evaluation(
        record_ref=ref, indicator_type=kind, outcome=Outcome.MATCHED if found else Outcome.NO_MATCH
    )


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(values))
