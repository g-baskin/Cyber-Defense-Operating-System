"""Shared ENG-041 test builders (synthetic only)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import health_support as h

from cdos.intel import IndicatorFeed, approve, load_synthetic_feed
from cdos.normalize import NormalizedEvent

AT = datetime(2026, 1, 31, tzinfo=UTC)
REVIEWER = "maintainer:intel-reviewer"
DAY = datetime(2026, 12, 16, 9, 30, tzinfo=UTC)  # human review decision time


def approved_feed() -> IndicatorFeed:
    return approve(load_synthetic_feed(), REVIEWER, DAY)


def f01_events() -> tuple[NormalizedEvent, ...]:
    catalog, _, mapping = h.promoted()
    records = json.loads((h.ROOT / "fixtures/records/f01/tenant-a-v1.json").read_text())
    return h.normalize(records, mapping, catalog)


def events(records: list[Any]) -> tuple[NormalizedEvent, ...]:
    catalog, _, mapping = h.promoted()
    return h.normalize(records, mapping, catalog)
