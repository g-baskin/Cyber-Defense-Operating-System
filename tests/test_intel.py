"""ENG-041 synthetic indicator feed, decay, review and correlation (INT-001 synthetic)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import health_support as h
import pytest
from intel_support import AT, DAY, REVIEWER, approved_feed, events, f01_events

from cdos.intel import (
    IndicatorFeed,
    IndicatorType,
    IntelError,
    IntelErrorCode,
    NotEvaluatedReason,
    Outcome,
    ReviewStatus,
    approve,
    check_wording,
    correlate,
    load_synthetic_feed,
    normalize_value,
    parse_feed,
    reject,
    seal,
    validate_feed,
)


def _edit(feed: IndicatorFeed, index: int, **changes: Any) -> IndicatorFeed:
    items = list(feed.indicators)
    items[index] = items[index].model_copy(update=changes)
    return seal(feed.model_copy(update={"indicators": tuple(items)}))


def test_packaged_feed_is_a_synthetic_sealed_candidate() -> None:
    feed = load_synthetic_feed()
    assert feed.synthetic is True and feed.review.status is ReviewStatus.CANDIDATE
    assert {i.type for i in feed.indicators} == set(IndicatorType)
    validate_feed(feed)


def test_unsourced_indicator_rejected() -> None:
    with pytest.raises(IntelError) as err:
        validate_feed(_edit(load_synthetic_feed(), 0, source=None))
    assert err.value.code is IntelErrorCode.UNSOURCED_INDICATOR


def test_unsourced_indicator_rejected_at_parse() -> None:
    feed = _edit(load_synthetic_feed(), 0, source=None)
    raw = feed.model_dump_json(by_alias=True).encode()
    with pytest.raises(IntelError) as err:
        parse_feed(raw)
    assert err.value.code is IntelErrorCode.UNSOURCED_INDICATOR


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        (IndicatorType.IP, "8.8.8.8"),
        (IndicatorType.IP, "10.0.0.1"),
        (IndicatorType.IP, "2001:4860::1"),
        (IndicatorType.DOMAIN, "example.com"),
        (IndicatorType.DOMAIN, "bad_label.example"),
        (IndicatorType.SHA256, "abc"),
        (IndicatorType.URL, "ftp://files.example/x"),
        (IndicatorType.URL, "https://user:pw@files.example/x"),
        (IndicatorType.URL, "https://files.example.com/x"),
    ],
)
def test_non_documentation_values_rejected(kind: IndicatorType, value: str) -> None:
    with pytest.raises(IntelError) as err:
        normalize_value(kind, value)
    assert err.value.code is IntelErrorCode.INVALID_VALUE


def test_documentation_values_normalized() -> None:
    assert normalize_value(IndicatorType.IP, "2001:DB8::0005") == "2001:db8::5"
    assert normalize_value(IndicatorType.DOMAIN, "Updates.Tenant-A.Example.") == (
        "updates.tenant-a.example"
    )
    assert normalize_value(IndicatorType.SHA256, "A" * 64) == "a" * 64


def test_non_canonical_value_in_feed_rejected() -> None:
    with pytest.raises(IntelError) as err:
        validate_feed(_edit(load_synthetic_feed(), 4, value="UPDATES.tenant-a.example"))
    assert err.value.code is IntelErrorCode.INVALID_VALUE


def test_invalid_window_digest_and_duplicates_rejected() -> None:
    feed = load_synthetic_feed()
    first = feed.indicators[0]
    with pytest.raises(IntelError) as err:
        validate_feed(_edit(feed, 0, valid_until=first.valid_from))
    assert err.value.code is IntelErrorCode.INVALID_WINDOW
    with pytest.raises(IntelError) as err:
        validate_feed(_edit(feed, 0, valid_until=first.valid_from + timedelta(days=400)))
    assert err.value.code is IntelErrorCode.INVALID_WINDOW
    with pytest.raises(IntelError) as err:
        validate_feed(_edit(feed, 1, value=first.value))
    assert err.value.code is IntelErrorCode.DUPLICATE_INDICATOR
    with pytest.raises(IntelError) as err:
        validate_feed(feed.model_copy(update={"revision": 2}))
    assert err.value.code is IntelErrorCode.DIGEST_MISMATCH


def test_confidence_bounds_enforced() -> None:
    raw = load_synthetic_feed().model_dump(mode="json", by_alias=True)
    raw["indicators"][0]["confidence"] = 101
    with pytest.raises(IntelError) as err:
        parse_feed(json.dumps(raw).encode())
    assert err.value.code is IntelErrorCode.RECORD_INVALID


def test_decay_is_linear_deterministic_and_zero_outside_window() -> None:
    item = load_synthetic_feed().indicators[0]  # 80, 60-day window
    assert item.decayed_confidence(item.valid_from) == 80
    assert item.decayed_confidence(AT) == 40  # 30 of 60 days remain
    assert item.decayed_confidence(item.valid_until - timedelta(seconds=1)) == 0
    assert item.decayed_confidence(item.valid_until) == 0
    assert item.decayed_confidence(item.valid_from - timedelta(seconds=1)) == 0
    samples = [item.valid_from + timedelta(days=d) for d in range(0, 61, 5)]
    values = [item.decayed_confidence(t) for t in samples]
    assert values == sorted(values, reverse=True)
    assert values == [item.decayed_confidence(t) for t in samples]


def test_feed_approval_requires_a_different_human() -> None:
    feed = load_synthetic_feed()
    with pytest.raises(IntelError) as err:
        approve(feed, feed.review.author, DAY)
    assert err.value.code is IntelErrorCode.SELF_REVIEW_DENIED
    with pytest.raises(IntelError) as err:
        approve(feed, "agent:other-agent", DAY)
    assert err.value.code is IntelErrorCode.AGENT_REVIEW_DENIED
    approved = approve(feed, REVIEWER, DAY)
    assert approved.review.status is ReviewStatus.APPROVED and approved.revision == 2
    validate_feed(approved)
    with pytest.raises(IntelError) as err:
        approve(approved, "maintainer:second", DAY)
    assert err.value.code is IntelErrorCode.TRANSITION_DENIED
    assert reject(feed, REVIEWER, DAY).review.status is ReviewStatus.REJECTED


def test_unapproved_feed_cannot_correlate() -> None:
    for feed in (load_synthetic_feed(), reject(load_synthetic_feed(), REVIEWER, DAY)):
        with pytest.raises(IntelError) as err:
            correlate(f01_events(), feed, AT)
        assert err.value.code is IntelErrorCode.FEED_NOT_APPROVED


def test_f01_correlation_produces_matched_indicator_with_decay() -> None:
    report = correlate(f01_events(), approved_feed(), AT)
    assert [(m.record_ref, m.indicator_id, m.field_path) for m in report.matches] == [
        ("a-f01-0001", "i-001", "dst_endpoint.ip")
    ]
    match = report.matches[0]
    assert match.kind == "matched_indicator"
    assert (match.base_confidence, match.decayed_confidence) == (80, 40)
    assert match.feed_revision == 2 and match.evaluated_at == AT


def test_expired_indicator_ignored() -> None:
    # a-f01-0002 targets 198.51.100.53 (i-002, expired 2025-12-31).
    report = correlate(f01_events(), approved_feed(), AT)
    assert all(m.indicator_id != "i-002" for m in report.matches)
    ip = [
        e
        for e in report.evaluations
        if e.record_ref == "a-f01-0002" and e.indicator_type is IndicatorType.IP
    ]
    assert ip[0].outcome is Outcome.NO_MATCH


def test_not_yet_valid_indicator_ignored_until_window_opens() -> None:
    record = h.clean_records(1)[0] | {"src": {"ip": "192.0.2.13", "port": 50001}}
    evs = events([record])
    assert correlate(evs, approved_feed(), AT).matches == ()
    later = datetime(2026, 6, 2, tzinfo=UTC)
    assert [m.indicator_id for m in correlate(evs, approved_feed(), later).matches] == ["i-003"]


def test_missing_field_is_not_evaluated_never_no_match() -> None:
    report = correlate(f01_events(), approved_feed(), AT)
    accepted = {e.record_ref for e in report.evaluations if e.record_ref}
    for ref in accepted:
        by_type = {e.indicator_type: e for e in report.evaluations if e.record_ref == ref}
        for kind in (IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.SHA256):
            assert by_type[kind].outcome is Outcome.NOT_EVALUATED
            assert by_type[kind].reason is NotEvaluatedReason.FIELD_ABSENT
    quarantined = [e for e in report.evaluations if e.record_ref is None]
    assert len(quarantined) == 3 * len(IndicatorType)
    assert {e.reason for e in quarantined} == {NotEvaluatedReason.RECORD_QUARANTINED}
    assert all(e.outcome is not Outcome.NO_MATCH for e in quarantined)


def test_no_active_indicators_is_not_evaluated() -> None:
    late = datetime(2026, 8, 1, tzinfo=UTC)  # only i-003 still active
    report = correlate(f01_events()[:1], approved_feed(), late)
    by_type = {e.indicator_type: e for e in report.evaluations}
    assert by_type[IndicatorType.IP].outcome is Outcome.NO_MATCH
    assert by_type[IndicatorType.DOMAIN].reason is NotEvaluatedReason.NO_ACTIVE_INDICATORS


def test_wording_guard() -> None:
    report = correlate(f01_events(), approved_feed(), AT)
    for match in report.matches:
        assert "matched indicator" in match.summary
        check_wording(match.summary)
        dumped = match.model_dump_json().lower()
        assert "compromis" not in dumped and "confirmed" not in dumped
    for text in ("Host compromised", "CONFIRMED hit", "malicious activity detected"):
        with pytest.raises(IntelError) as err:
            check_wording(text)
        assert err.value.code is IntelErrorCode.FORBIDDEN_WORDING
    with pytest.raises(IntelError) as err:
        validate_feed(_edit(load_synthetic_feed(), 0, description="Confirmed bad address"))
    assert err.value.code is IntelErrorCode.FORBIDDEN_WORDING


def _forged(**review: Any) -> bytes:
    """A feed JSON whose review claims a decision that never passed approve()."""
    feed = load_synthetic_feed()
    forged = seal(
        feed.model_copy(update={"review": feed.review.model_copy(update=review), "revision": 2})
    )
    return forged.model_dump_json(by_alias=True).encode()


def test_forged_approved_feed_json_rejected_at_acceptance() -> None:
    author = load_synthetic_feed().review.author
    approved = ReviewStatus.APPROVED
    cases = {
        IntelErrorCode.SELF_REVIEW_DENIED: _forged(
            status=approved, reviewer=author, decided_at=DAY
        ),
        IntelErrorCode.AGENT_REVIEW_DENIED: _forged(
            status=approved, reviewer="agent:other-agent", decided_at=DAY
        ),
        IntelErrorCode.REVIEW_INCOMPLETE: _forged(status=approved, reviewer=REVIEWER),
    }
    for expected, raw in cases.items():
        with pytest.raises(IntelError) as err:
            parse_feed(raw)
        assert err.value.code is expected
    no_reviewer = _forged(status=approved, decided_at=DAY)
    with pytest.raises(IntelError) as err:
        parse_feed(no_reviewer)
    assert err.value.code is IntelErrorCode.REVIEW_INCOMPLETE
    candidate_with_decision = _forged(reviewer=REVIEWER, decided_at=DAY)
    with pytest.raises(IntelError) as err:
        parse_feed(candidate_with_decision)
    assert err.value.code is IntelErrorCode.REVIEW_INCOMPLETE
    # The same forgery cannot be used to correlate either.
    forged = IndicatorFeed.model_validate_json(cases[IntelErrorCode.SELF_REVIEW_DENIED])
    with pytest.raises(IntelError) as err:
        correlate(f01_events(), forged, AT)
    assert err.value.code is IntelErrorCode.SELF_REVIEW_DENIED
    # A genuinely approved feed round-trips through acceptance.
    genuine = approved_feed()
    assert parse_feed(genuine.model_dump_json(by_alias=True).encode()) == genuine


def test_sub_second_window_decays_in_microseconds() -> None:
    item = load_synthetic_feed().indicators[0]
    start = datetime(2026, 1, 1, tzinfo=UTC)
    short = item.model_copy(
        update={"valid_from": start, "valid_until": start + timedelta(milliseconds=500)}
    )
    assert short.decayed_confidence(start) == 80
    assert short.decayed_confidence(start + timedelta(milliseconds=250)) == 40
    assert short.decayed_confidence(start + timedelta(microseconds=499_999)) == 0
    assert short.decayed_confidence(start + timedelta(milliseconds=500)) == 0
    tiny = item.model_copy(
        update={"valid_from": start, "valid_until": start + timedelta(microseconds=1)}
    )
    assert tiny.decayed_confidence(start) == 80
    feed = seal(
        load_synthetic_feed().model_copy(
            update={"indicators": (short, *load_synthetic_feed().indicators[1:])}
        )
    )
    validate_feed(feed)  # a positive sub-second window is valid


def test_non_positive_window_rejected_at_validation() -> None:
    raw = load_synthetic_feed().model_dump(mode="json", by_alias=True)
    raw["indicators"][0]["valid_until"] = raw["indicators"][0]["valid_from"]
    with pytest.raises(IntelError) as err:
        parse_feed(json.dumps(raw).encode())
    assert err.value.code is IntelErrorCode.RECORD_INVALID
    item = load_synthetic_feed().indicators[0]
    with pytest.raises(ValueError, match="valid_until must be after valid_from"):
        type(item).model_validate(
            item.model_dump() | {"valid_until": item.valid_from - timedelta(microseconds=1)}
        )


def test_matches_pin_the_indicator_digest() -> None:
    from cdos.intel.models import indicator_digest

    feed = approved_feed()
    match = correlate(f01_events(), feed, AT).matches[0]
    assert match.indicator_digest == indicator_digest(feed.indicators[0])
    changed = feed.indicators[0].model_copy(update={"confidence": 81})
    assert indicator_digest(changed) != match.indicator_digest
