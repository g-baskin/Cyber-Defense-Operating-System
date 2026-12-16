"""Proposed P1 local synthetic evaluation ceilings (validation plan section 5).

These are hard upper bounds for contract validation, not measured capacity or SLA values.
Capabilities, grants and budgets may be tighter but never looser.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

P1_MAX_INTERVAL = timedelta(days=31)
P1_MAX_FIELDS = 50
P1_MAX_PREDICATES = 20
P1_MAX_FILTER_DEPTH = 4
P1_MAX_SAMPLE_ROWS = 1_000
P1_MAX_RESULT_BYTES = 2 * 1024 * 1024
P1_MAX_DEADLINE_SECONDS = 10
P1_MAX_PAGE_SIZE = 100
# Contract-level bounds chosen for ENG-006; not taken from the validation plan table.
MAX_IN_VALUES = 50
MAX_STRING_VALUE_LENGTH = 256
MAX_GROUP_BY_FIELDS = 5


class QueryLimits(BaseModel):
    """Per-capability limits; each value must stay within the P1 ceilings."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_interval: timedelta = P1_MAX_INTERVAL
    max_fields: int = Field(default=P1_MAX_FIELDS, ge=1, le=P1_MAX_FIELDS)
    max_predicates: int = Field(default=P1_MAX_PREDICATES, ge=0, le=P1_MAX_PREDICATES)
    max_filter_depth: int = Field(default=P1_MAX_FILTER_DEPTH, ge=1, le=P1_MAX_FILTER_DEPTH)
    max_sample_rows: int = Field(default=P1_MAX_SAMPLE_ROWS, ge=1, le=P1_MAX_SAMPLE_ROWS)
    max_result_bytes: int = Field(default=P1_MAX_RESULT_BYTES, ge=1, le=P1_MAX_RESULT_BYTES)
    deadline_seconds: int = Field(default=P1_MAX_DEADLINE_SECONDS, ge=1, le=P1_MAX_DEADLINE_SECONDS)

    @model_validator(mode="after")
    def _interval_within_ceiling(self) -> Self:
        if self.max_interval <= timedelta(0) or self.max_interval > P1_MAX_INTERVAL:
            raise ValueError("max_interval must be positive and at most 31 days")
        return self


P1_LIMITS = QueryLimits()
