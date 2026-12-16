"""Synthetic threat-intelligence indicators and correlation (ENG-041)."""

from cdos.intel.correlate import (
    CorrelationReport,
    Evaluation,
    IndicatorMatch,
    NotEvaluatedReason,
    Outcome,
    correlate,
)
from cdos.intel.feed import approve, load_synthetic_feed, parse_feed, reject, validate_feed
from cdos.intel.models import (
    Indicator,
    IndicatorFeed,
    IndicatorType,
    IntelError,
    IntelErrorCode,
    ReviewStatus,
    SourceReference,
    check_wording,
    compute_digest,
    normalize_value,
    seal,
)

__all__ = [
    "CorrelationReport",
    "Evaluation",
    "Indicator",
    "IndicatorFeed",
    "IndicatorMatch",
    "IndicatorType",
    "IntelError",
    "IntelErrorCode",
    "NotEvaluatedReason",
    "Outcome",
    "ReviewStatus",
    "SourceReference",
    "approve",
    "check_wording",
    "compute_digest",
    "correlate",
    "load_synthetic_feed",
    "normalize_value",
    "parse_feed",
    "reject",
    "seal",
    "validate_feed",
]
