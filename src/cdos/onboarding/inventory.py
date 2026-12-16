"""Example-free field inventory for one format candidate (ENG-018, V03/V05 subset)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .limits import MAX_DISTINCT_FIELDS
from .models import FieldInventory, FieldSummary, OnboardingErrorCode, PrimitiveType
from .parsers import FormatLimitError, Observation


@dataclass
class _Stats:
    present: int = 0
    nulls: int = 0
    empties: int = 0
    max_length: int = 0
    types: dict[PrimitiveType, int] = field(default_factory=dict)


def build_inventory(records: list[list[Observation]]) -> FieldInventory:
    """Names, primitive type counts and null/empty/length statistics; never values."""

    stats: dict[str, _Stats] = {}
    for observations in records:
        seen: set[str] = set()
        for item in observations:
            entry = stats.get(item.name)
            if entry is None:
                if len(stats) >= MAX_DISTINCT_FIELDS:
                    raise FormatLimitError(OnboardingErrorCode.TOO_MANY_FIELDS, None)
                entry = stats[item.name] = _Stats()
            if item.name not in seen:
                entry.present += 1
                seen.add(item.name)
            entry.types[item.ptype] = entry.types.get(item.ptype, 0) + 1
            if item.ptype is PrimitiveType.NULL:
                entry.nulls += 1
            elif item.ptype is PrimitiveType.STRING and item.length == 0:
                entry.empties += 1
            entry.max_length = max(entry.max_length, item.length)
    return FieldInventory(
        record_count=len(records),
        fields=tuple(
            FieldSummary(
                name=name,
                present_count=entry.present,
                null_count=entry.nulls,
                empty_count=entry.empties,
                max_length=entry.max_length,
                type_counts={t: entry.types[t] for t in PrimitiveType if t in entry.types},
            )
            for name, entry in sorted(stats.items())
        ),
    )
