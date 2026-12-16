"""Fixed UTC reference clock for deterministic synthetic tests (ENG-009, V08, V15)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

# Query/evaluation time for every harness run. It sits after the F01 window
# (2026-01-15T12:00:00Z to 2026-01-15T12:15:00Z) so window, receipt and query
# time stay distinguishable.
REFERENCE_INSTANT = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)


@dataclass(frozen=True)
class FixedClock:
    """Immutable clock. Pass it wherever production code accepts ``clock: () -> datetime``."""

    instant: datetime = REFERENCE_INSTANT

    def __post_init__(self) -> None:
        if self.instant.tzinfo is None or self.instant.utcoffset() != timedelta(0):
            raise ValueError("reference clock must be timezone-aware UTC")

    def __call__(self) -> datetime:
        return self.instant

    def now(self) -> datetime:
        return self.instant

    def plus(self, delta: timedelta) -> FixedClock:
        """Return a new clock; the original is never mutated."""

        return FixedClock(self.instant + delta)


REFERENCE_CLOCK = FixedClock()
