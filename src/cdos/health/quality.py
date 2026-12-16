"""ENG-021 data-quality classification matrix across event families (pure, deterministic).

Every documented field of every assessed record gets exactly one ``FieldClass`` and every record
gets one ``EventTimeClass`` plus zero or more ``TimeFlag`` values. Classes are derived from the
ENG-013/017 field outcomes and the ENG-021 per-field applicability that the normalizer computed
from the profile revision's closed condition language. Nothing is inferred beyond those facts:
a conditional value whose applicability cannot be decided is ``unknown``, never "not a defect".

Staleness is a property of a source over a window, not of a record; it is reported once in
``TimeQuality.stale`` with its cadence reason.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from datetime import timedelta
from enum import StrEnum
from typing import Final

from pydantic import BaseModel, ConfigDict

from cdos.catalog.conditions import Applicability
from cdos.catalog.models import Conditionality, NativeField, SemanticRole
from cdos.normalize.engine import FieldOutcome, FieldResult, NormalizedEvent, QuarantineReason

CLASSIFIER_VERSION: Final = "eng021-quality-1"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FieldClass(StrEnum):
    PRESENT_VALID = "present_valid"
    MISSING_REQUIRED = "missing_required"
    MISSING_CONDITIONAL_APPLICABLE = "missing_conditional_applicable"
    MISSING_CONDITIONAL_NOT_APPLICABLE = "missing_conditional_not_applicable"
    ABSENT_OPTIONAL = "absent_optional"
    EXPLICIT_NULL = "explicit_null"
    EMPTY = "empty"
    REDACTED = "redacted"
    INVALID_TYPE = "invalid_type"
    INVALID_VALUE = "invalid_value"
    UNMAPPED_VALUE = "unmapped_value"
    UNKNOWN = "unknown"


class EventTimeClass(StrEnum):
    VALID = "valid"
    INVALID = "invalid"
    """Absent, null, empty, unparseable, out-of-range or over-precise event time."""
    AMBIGUOUS_TZ = "ambiguous_tz"


class TimeFlag(StrEnum):
    LATE = "late"
    RECEIPT_BEFORE_EVENT = "receipt_before_event"
    RECEIPT_DELAY_UNKNOWN = "receipt_delay_unknown"
    INGESTION_DELAY_UNKNOWN = "ingestion_delay_unknown"
    DUPLICATE = "duplicate"


_DIRECT: Final = {
    FieldOutcome.MAPPED: FieldClass.PRESENT_VALID,
    FieldOutcome.NOT_PROJECTED: FieldClass.PRESENT_VALID,
    FieldOutcome.MISSING_REQUIRED: FieldClass.MISSING_REQUIRED,
    FieldOutcome.ABSENT_OPTIONAL: FieldClass.ABSENT_OPTIONAL,
    FieldOutcome.EXPLICIT_NULL: FieldClass.EXPLICIT_NULL,
    FieldOutcome.EMPTY: FieldClass.EMPTY,
    FieldOutcome.REDACTED: FieldClass.REDACTED,
    FieldOutcome.INVALID_TYPE: FieldClass.INVALID_TYPE,
    FieldOutcome.INVALID_VALUE: FieldClass.INVALID_VALUE,
    FieldOutcome.UNMAPPED_VALUE: FieldClass.UNMAPPED_VALUE,
}
_CONDITIONAL: Final = {
    Applicability.APPLICABLE: FieldClass.MISSING_CONDITIONAL_APPLICABLE,
    Applicability.NOT_APPLICABLE: FieldClass.MISSING_CONDITIONAL_NOT_APPLICABLE,
}
_AMBIGUOUS: Final = frozenset(
    {QuarantineReason.AMBIGUOUS_TIMEZONE, QuarantineReason.TIMEZONE_CONFLICT}
)


class RecordQuality(_Frozen):
    index: int
    status: str
    event_time: EventTimeClass
    time_flags: tuple[TimeFlag, ...]
    fields: dict[str, FieldClass]


class FieldClassCounts(_Frozen):
    path: str
    conditionality: str
    rule_mode: str | None
    counts: dict[str, int]
    """Nonzero class counts only, keyed by ``FieldClass`` value."""


class DataQuality(_Frozen):
    classifier: str = CLASSIFIER_VERSION
    event_family: str | None
    late_threshold_seconds: int
    records: tuple[RecordQuality, ...]
    fields: tuple[FieldClassCounts, ...]
    event_time_counts: dict[str, int]
    time_flag_counts: dict[str, int]


def classify_field(result: FieldResult | None) -> FieldClass:
    if result is None:
        return FieldClass.UNKNOWN
    if result.outcome is FieldOutcome.MISSING_CONDITIONAL:
        applicability = result.applicability or Applicability.UNKNOWN
        return _CONDITIONAL.get(applicability, FieldClass.UNKNOWN)
    return _DIRECT[result.outcome]


def event_digest(event: NormalizedEvent) -> str:
    encoded = json.dumps(event.ocsf_event, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _event_time(event: NormalizedEvent, event_paths: frozenset[str]) -> EventTimeClass:
    if any(i.native_path in event_paths and i.reason in _AMBIGUOUS for i in event.quarantine):
        return EventTimeClass.AMBIGUOUS_TZ
    return EventTimeClass.VALID if event.time.event_time is not None else EventTimeClass.INVALID


def classify_events(
    fields: Sequence[NativeField],
    events: Sequence[NormalizedEvent],
    *,
    event_family: str | None,
    late_threshold: timedelta,
) -> DataQuality:
    """Per record and per field classification over one batch normalized with one revision."""
    event_paths = frozenset(f.path for f in fields if f.semantic_role is SemanticRole.EVENT_TIME)
    has_ingestion = any(f.semantic_role is SemanticRole.INGESTION_TIME for f in fields)
    threshold_ms = int(late_threshold.total_seconds() * 1000)
    seen: set[str] = set()
    records: list[RecordQuality] = []
    per_field: dict[str, Counter[str]] = {field.path: Counter() for field in fields}
    for index, event in enumerate(events):
        outcomes = {result.native_path: result for result in event.field_outcomes}
        classes = {field.path: classify_field(outcomes.get(field.path)) for field in fields}
        for path, item in classes.items():
            per_field[path][item.value] += 1
        time_class = _event_time(event, event_paths)
        flags: list[TimeFlag] = []
        if time_class is EventTimeClass.VALID:
            delay = event.time.receipt_delay_ms
            if delay is None:
                flags.append(TimeFlag.RECEIPT_DELAY_UNKNOWN)
            elif delay < 0:
                flags.append(TimeFlag.RECEIPT_BEFORE_EVENT)
            elif delay > threshold_ms:
                flags.append(TimeFlag.LATE)
        if has_ingestion and event.time.ingestion_delay_ms is None:
            flags.append(TimeFlag.INGESTION_DELAY_UNKNOWN)
        if event.status == "accepted":
            digest = event_digest(event)
            if digest in seen:
                flags.append(TimeFlag.DUPLICATE)
            seen.add(digest)
        records.append(
            RecordQuality(
                index=index,
                status=event.status,
                event_time=time_class,
                time_flags=tuple(flags),
                fields=classes,
            )
        )
    return DataQuality(
        event_family=event_family,
        late_threshold_seconds=int(late_threshold.total_seconds()),
        records=tuple(records),
        fields=tuple(
            FieldClassCounts(
                path=field.path,
                conditionality=field.conditionality.value,
                rule_mode=field.applicability_rule.mode.value
                if field.applicability_rule is not None
                else None,
                counts=dict(sorted(per_field[field.path].items())),
            )
            for field in fields
        ),
        event_time_counts=dict(sorted(Counter(r.event_time.value for r in records).items())),
        time_flag_counts=dict(
            sorted(Counter(flag.value for r in records for flag in r.time_flags).items())
        ),
    )


def conditional_defects(results: Sequence[FieldResult], field: NativeField) -> int:
    """Missing values of a conditional field whose rule decided it applies to the record."""
    if field.conditionality is not Conditionality.CONDITIONAL:
        return 0
    return sum(
        r.outcome is FieldOutcome.MISSING_CONDITIONAL
        and r.applicability is Applicability.APPLICABLE
        for r in results
    )
