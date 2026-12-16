"""Feed validation and review lifecycle (ENG-041).

A feed is usable only when approved. Approval is a human decision recorded in a new revision:
the reviewer must differ from the author, and actors in the ``agent:`` namespace cannot review
(agents never approve). Validation rejects unsourced indicators, non-documentation values,
invalid or over-long validity windows, duplicates, forbidden wording and digest mismatch.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from functools import cache
from importlib.resources import files
from typing import Final

from pydantic import ValidationError

from cdos.intel.models import (
    MAX_VALIDITY_DAYS,
    IndicatorFeed,
    IntelError,
    IntelErrorCode,
    Review,
    ReviewStatus,
    check_wording,
    compute_digest,
    normalize_value,
    seal,
)

SYNTHETIC_FEED_FILE: Final = "cdos-synthetic-indicators-1.0.0.json"
AGENT_NAMESPACE: Final = "agent:"
_MAX_BYTES: Final = 256 * 1024


def _check_review(review: Review) -> None:
    """Acceptance-time review invariants; applies to every feed, however it was produced."""
    if review.status is ReviewStatus.CANDIDATE:
        if review.reviewer is not None or review.decided_at is not None:
            raise IntelError(IntelErrorCode.REVIEW_INCOMPLETE, "candidate carries a decision")
        return
    if review.reviewer is None or review.decided_at is None:
        raise IntelError(IntelErrorCode.REVIEW_INCOMPLETE, "decision without reviewer or time")
    if review.reviewer == review.author:
        raise IntelError(IntelErrorCode.SELF_REVIEW_DENIED)
    if review.reviewer.startswith(AGENT_NAMESPACE):
        raise IntelError(IntelErrorCode.AGENT_REVIEW_DENIED)


def validate_feed(feed: IndicatorFeed) -> None:
    _check_review(feed.review)
    seen: set[str] = set()
    keys: set[tuple[str, str]] = set()
    for item in feed.indicators:
        if item.source is None:
            raise IntelError(IntelErrorCode.UNSOURCED_INDICATOR, item.indicator_id)
        if normalize_value(item.type, item.value) != item.value:
            raise IntelError(IntelErrorCode.INVALID_VALUE, item.indicator_id)
        span = item.valid_until - item.valid_from
        if span <= timedelta(0) or span > timedelta(days=MAX_VALIDITY_DAYS):
            raise IntelError(IntelErrorCode.INVALID_WINDOW, item.indicator_id)
        check_wording(item.description)
        if item.indicator_id in seen or (item.type.value, item.value) in keys:
            raise IntelError(IntelErrorCode.DUPLICATE_INDICATOR, item.indicator_id)
        seen.add(item.indicator_id)
        keys.add((item.type.value, item.value))
    if compute_digest(feed) != feed.content_digest:
        raise IntelError(IntelErrorCode.DIGEST_MISMATCH, f"{feed.feed_id} r{feed.revision}")


def parse_feed(raw: bytes) -> IndicatorFeed:
    if len(raw) > _MAX_BYTES:
        raise IntelError(IntelErrorCode.RECORD_INVALID, "feed too large")
    try:
        feed = IndicatorFeed.model_validate_json(raw)
    except ValidationError as exc:
        raise IntelError(
            IntelErrorCode.RECORD_INVALID, f"{exc.error_count()} validation error(s)"
        ) from None
    validate_feed(feed)
    return feed


def require_approved(feed: IndicatorFeed) -> None:
    validate_feed(feed)
    if feed.review.status is not ReviewStatus.APPROVED:
        raise IntelError(IntelErrorCode.FEED_NOT_APPROVED, feed.feed_id)


def _decide(
    feed: IndicatorFeed, status: ReviewStatus, reviewer: str, at: datetime
) -> IndicatorFeed:
    validate_feed(feed)
    if feed.review.status is not ReviewStatus.CANDIDATE:
        raise IntelError(IntelErrorCode.TRANSITION_DENIED, feed.feed_id)
    if reviewer == feed.review.author:
        raise IntelError(IntelErrorCode.SELF_REVIEW_DENIED, feed.feed_id)
    if reviewer.startswith(AGENT_NAMESPACE):
        raise IntelError(IntelErrorCode.AGENT_REVIEW_DENIED, feed.feed_id)
    review = Review(status=status, author=feed.review.author, reviewer=reviewer, decided_at=at)
    return seal(feed.model_copy(update={"revision": feed.revision + 1, "review": review}))


def approve(feed: IndicatorFeed, reviewer: str, at: datetime) -> IndicatorFeed:
    return _decide(feed, ReviewStatus.APPROVED, reviewer, at)


def reject(feed: IndicatorFeed, reviewer: str, at: datetime) -> IndicatorFeed:
    return _decide(feed, ReviewStatus.REJECTED, reviewer, at)


@cache
def load_synthetic_feed() -> IndicatorFeed:
    """Packaged candidate feed; it must be approved by a human before any use."""
    return parse_feed(files("cdos.intel").joinpath("data", SYNTHETIC_FEED_FILE).read_bytes())
