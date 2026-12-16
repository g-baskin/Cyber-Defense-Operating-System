"""Synthetic threat-intelligence indicator contracts (ENG-041, INT-001 synthetic portion).

Indicators are claims from a named source with a confidence and a validity window; they are not
findings and never establish that anything happened. Values are restricted to documentation
ranges (RFC 5737 IPv4, RFC 3849 IPv6, the reserved ``.example`` and ``.test`` names), so a
synthetic feed cannot carry a real-world address or domain.

Decay is linear and computed with integer arithmetic so it is identical on every platform:
``decayed = floor(confidence * (valid_until - at) / (valid_until - valid_from))`` for
``valid_from <= at < valid_until``; outside the window the indicator is not active at all.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, Final, Literal, Self
from urllib.parse import urlsplit

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

ActorId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9:._-]{2,99}$")]
MAX_VALIDITY_DAYS: Final = 366
_DOC_NETWORKS: Final = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
_DOC_TLDS: Final = ("example", "test")
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Generated text may say an indicator matched; it may never assert an incident or a verdict.
FORBIDDEN_WORDING: Final = re.compile(
    r"compromis|confirmed|malicious activity detected", re.IGNORECASE
)


class IntelErrorCode(StrEnum):
    UNSOURCED_INDICATOR = "unsourced_indicator"
    INVALID_VALUE = "invalid_value"
    INVALID_WINDOW = "invalid_window"
    DUPLICATE_INDICATOR = "duplicate_indicator"
    DIGEST_MISMATCH = "digest_mismatch"
    SELF_REVIEW_DENIED = "self_review_denied"
    AGENT_REVIEW_DENIED = "agent_review_denied"
    TRANSITION_DENIED = "transition_denied"
    FEED_NOT_APPROVED = "feed_not_approved"
    FORBIDDEN_WORDING = "forbidden_wording"
    RECORD_INVALID = "record_invalid"


class IntelError(Exception):
    """Stable rejection; the detail never echoes indicator values."""

    def __init__(self, code: IntelErrorCode, detail: str = "rejected") -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code


class IndicatorType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    SHA256 = "sha256"
    URL = "url"


class ReviewStatus(StrEnum):
    CANDIDATE = "candidate"
    APPROVED = "approved"
    REJECTED = "rejected"


def check_wording(text: str) -> str:
    if FORBIDDEN_WORDING.search(text):
        raise IntelError(IntelErrorCode.FORBIDDEN_WORDING)
    return text


def _documentation_domain(host: str) -> bool:
    labels = host.split(".")
    return (
        len(host) <= 253
        and len(labels) >= 2
        and labels[-1] in _DOC_TLDS
        and all(_LABEL.fullmatch(label) for label in labels)
    )


def _documentation_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return str(address) == value and any(address in net for net in _DOC_NETWORKS)


def normalize_value(kind: IndicatorType, value: str) -> str:
    """Canonical value or ``IntelError(invalid_value)``; never accepts real-world values."""
    if kind is IndicatorType.IP:
        try:
            canonical = str(ipaddress.ip_address(value.strip()))
        except ValueError:
            raise IntelError(IntelErrorCode.INVALID_VALUE) from None
        if not _documentation_ip(canonical):
            raise IntelError(IntelErrorCode.INVALID_VALUE)
        return canonical
    if kind is IndicatorType.DOMAIN:
        host = value.strip().lower().rstrip(".")
        if not _documentation_domain(host):
            raise IntelError(IntelErrorCode.INVALID_VALUE)
        return host
    if kind is IndicatorType.SHA256:
        digest = value.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise IntelError(IntelErrorCode.INVALID_VALUE)
        return digest
    if len(value) > 500 or any(c.isspace() for c in value):
        raise IntelError(IntelErrorCode.INVALID_VALUE)
    parts = urlsplit(value)
    host = (parts.hostname or "").lower()
    if (
        parts.scheme not in {"http", "https"}
        or parts.username
        or parts.password
        or not (_documentation_domain(host) or _documentation_ip(host.strip("[]")))
    ):
        raise IntelError(IntelErrorCode.INVALID_VALUE)
    return value


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class SourceReference(_Frozen):
    """Provenance of an indicator: who asserted it and where that assertion is recorded."""

    name: str = Field(min_length=3, max_length=120)
    reference: str = Field(min_length=3, max_length=300)
    retrieved_on: date


class Indicator(_Frozen):
    indicator_id: str = Field(pattern=r"^i-\d{3,6}$")
    type: IndicatorType
    value: str = Field(min_length=1, max_length=500)
    source: SourceReference | None = None
    confidence: int = Field(ge=0, le=100)
    valid_from: AwareDatetime
    valid_until: AwareDatetime
    description: str = Field(min_length=5, max_length=300)

    def active_at(self, at: datetime) -> bool:
        return self.valid_from <= at < self.valid_until

    def decayed_confidence(self, at: datetime) -> int:
        """Linear integer decay to zero at ``valid_until``; 0 outside the validity window."""
        if not self.active_at(at):
            return 0
        total = int((self.valid_until - self.valid_from).total_seconds())
        remaining = int((self.valid_until - at).total_seconds())
        return (self.confidence * remaining) // total


class Review(_Frozen):
    status: ReviewStatus
    author: ActorId
    reviewer: ActorId | None = None
    reviewed_on: date | None = None

    @model_validator(mode="after")
    def decided(self) -> Self:
        if (self.status is ReviewStatus.CANDIDATE) != (self.reviewer is None):
            raise ValueError("reviewer is set exactly for decided feeds")
        return self


class IndicatorFeed(_Frozen):
    schema_: Literal["cdos.intel-feed/1"] = Field(alias="schema")
    feed_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    revision: int = Field(ge=1, le=10_000)
    synthetic: Literal[True]
    indicators: tuple[Indicator, ...] = Field(min_length=1, max_length=1000)
    review: Review
    content_digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)


def canonical_bytes(feed: IndicatorFeed) -> bytes:
    body = feed.model_dump(mode="json", by_alias=True, exclude={"content_digest"})
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def compute_digest(feed: IndicatorFeed) -> str:
    return hashlib.sha256(canonical_bytes(feed)).hexdigest()


def seal(feed: IndicatorFeed) -> IndicatorFeed:
    return feed.model_copy(update={"content_digest": compute_digest(feed)})
