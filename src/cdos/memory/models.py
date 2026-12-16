"""Typed, immutable tenant context facts (ENG-037; AI-005, AI-013 contract portion, A05).

A context fact is organizational knowledge ("this service is approved", "this asset is
critical") that a human created or approved. Facts are versioned and sealed with a SHA-256
digest; an edit is a new version. Values are closed, typed structures: there is no
instructions field, and the optional ``description`` is bounded, inert text that no
validation, authorization or policy code reads. Retrieved facts are labelled untrusted data
and carry no permission, policy or capability semantics.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from cdos.agents.models import DefinitionRef

# Contract-level P1 ceilings chosen for ENG-037 (not measured capacity).
P1_MAX_SCOPE_REFS = 20
P1_MAX_EVIDENCE_REFS = 10
P1_MAX_DESCRIPTION_CHARS = 500
P1_MAX_FACT_LIFETIME = timedelta(days=400)
P1_MAX_RESULTS = 50
P1_EXPIRING_WINDOW = timedelta(days=14)

Token = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,99}$")]
FieldPath = Annotated[
    str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63}){0,7}$")
]
MatchValue = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:/@*-]{1,200}$")]
# The whole reference (prefix included) is capped at 128 characters to match the
# varchar(128) storage columns in migration 0009; the patterns only fix the shape.
P1_MAX_REF_CHARS = 128
ScopeRef = Annotated[
    str,
    StringConstraints(
        pattern=r"^(source|asset|identity):[A-Za-z0-9][A-Za-z0-9._-]{0,126}$",
        max_length=P1_MAX_REF_CHARS,
    ),
]
EvidenceRef = Annotated[
    str,
    StringConstraints(
        pattern=r"^evidence:[A-Za-z0-9][A-Za-z0-9._-]{0,126}$", max_length=P1_MAX_REF_CHARS
    ),
]
CaseRef = Annotated[
    str,
    StringConstraints(
        pattern=r"^case:[A-Za-z0-9][A-Za-z0-9._-]{0,126}$", max_length=P1_MAX_REF_CHARS
    ),
]
InertDescription = Annotated[
    str, StringConstraints(min_length=1, max_length=P1_MAX_DESCRIPTION_CHARS)
]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]

_FROZEN = ConfigDict(frozen=True, extra="forbid")


class FactKind(StrEnum):
    APPROVED_SERVICE = "approved_service"
    KNOWN_BENIGN_PATTERN = "known_benign_pattern"
    ASSET_CRITICALITY = "asset_criticality"
    BUSINESS_OWNER = "business_owner"
    MAINTENANCE_WINDOW = "maintenance_window"
    EXPECTED_BEHAVIOR = "expected_behavior"


class Protocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"
    HTTPS = "https"
    SSH = "ssh"
    DNS = "dns"


class Criticality(StrEnum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


class Weekday(StrEnum):
    MON = "mon"
    TUE = "tue"
    WED = "wed"
    THU = "thu"
    FRI = "fri"
    SAT = "sat"
    SUN = "sun"


class ApprovedServiceValue(BaseModel):
    model_config = _FROZEN
    kind: Literal[FactKind.APPROVED_SERVICE] = FactKind.APPROVED_SERVICE
    service: Token
    protocol: Protocol
    ports: frozenset[Annotated[int, Field(ge=1, le=65535)]] = Field(min_length=1, max_length=20)


class KnownBenignPatternValue(BaseModel):
    model_config = _FROZEN
    kind: Literal[FactKind.KNOWN_BENIGN_PATTERN] = FactKind.KNOWN_BENIGN_PATTERN
    pattern_id: Token
    event_class: Token
    field: FieldPath
    match: Literal["equals", "prefix"]
    value: MatchValue


class AssetCriticalityValue(BaseModel):
    model_config = _FROZEN
    kind: Literal[FactKind.ASSET_CRITICALITY] = FactKind.ASSET_CRITICALITY
    level: Criticality


class BusinessOwnerValue(BaseModel):
    model_config = _FROZEN
    kind: Literal[FactKind.BUSINESS_OWNER] = FactKind.BUSINESS_OWNER
    owner_actor_id: UUID
    team: Token


class MaintenanceWindowValue(BaseModel):
    model_config = _FROZEN
    kind: Literal[FactKind.MAINTENANCE_WINDOW] = FactKind.MAINTENANCE_WINDOW
    weekdays: frozenset[Weekday] = Field(min_length=1, max_length=7)
    start_minute_utc: int = Field(ge=0, le=1439)
    duration_minutes: int = Field(ge=1, le=1440)


class ExpectedBehaviorValue(BaseModel):
    model_config = _FROZEN
    kind: Literal[FactKind.EXPECTED_BEHAVIOR] = FactKind.EXPECTED_BEHAVIOR
    behavior_id: Token
    event_class: Token
    max_events_per_hour: int = Field(ge=0, le=1_000_000)


FactValue = Annotated[
    ApprovedServiceValue
    | KnownBenignPatternValue
    | AssetCriticalityValue
    | BusinessOwnerValue
    | MaintenanceWindowValue
    | ExpectedBehaviorValue,
    Field(discriminator="kind"),
]


class FactScope(BaseModel):
    """Which sources, assets and identities the fact is about (references only)."""

    model_config = _FROZEN
    refs: frozenset[ScopeRef] = Field(min_length=1, max_length=P1_MAX_SCOPE_REFS)


class HumanAuthored(BaseModel):
    model_config = _FROZEN
    kind: Literal["human_author"] = "human_author"
    author_actor_id: UUID


class DerivedFromVerdict(BaseModel):
    model_config = _FROZEN
    kind: Literal["derived_from_verdict"] = "derived_from_verdict"
    case_ref: CaseRef
    evidence_refs: frozenset[EvidenceRef] = Field(min_length=1, max_length=P1_MAX_EVIDENCE_REFS)


Provenance = Annotated[HumanAuthored | DerivedFromVerdict, Field(discriminator="kind")]


class Proposer(BaseModel):
    """Who submitted the version: a human principal, or a principal acting as a pinned agent."""

    model_config = _FROZEN
    actor_id: UUID
    agent: DefinitionRef | None = None

    @property
    def is_agent(self) -> bool:
        return self.agent is not None


class ReviewVerdict(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"
    REVOKE = "revoke"


class ReviewState(StrEnum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"


class Lifecycle(StrEnum):
    PENDING = "pending"
    ACTIVE = "active"
    EXPIRING = "expiring"
    EXPIRED = "expired"
    REVOKED = "revoked"
    SUPERSEDED = "superseded"
    REJECTED = "rejected"


class FactVersion(BaseModel):
    """One immutable, sealed version of a fact."""

    model_config = _FROZEN

    tenant_id: UUID
    fact_id: UUID
    version: int = Field(ge=1, le=10_000)
    kind: FactKind
    value: FactValue
    scope: FactScope
    provenance: Provenance
    proposer: Proposer
    description: InertDescription | None = None
    created_at: AwareDatetime
    expires_at: AwareDatetime | None = None
    content_digest: Sha256

    @model_validator(mode="after")
    def _validate(self) -> FactVersion:
        if self.value.kind is not self.kind:
            raise ValueError("fact value kind mismatch")
        if self.proposer.is_agent and not isinstance(self.provenance, DerivedFromVerdict):
            raise ValueError("agent proposals must be derived from a verdict")
        if isinstance(self.provenance, HumanAuthored) and (
            self.provenance.author_actor_id != self.proposer.actor_id
        ):
            raise ValueError("human author must be the proposer")
        if self.expires_at is not None and not (
            self.created_at < self.expires_at <= self.created_at + P1_MAX_FACT_LIFETIME
        ):
            raise ValueError("expiry out of bounds")
        return self

    def digest(self) -> str:
        body = self.model_dump(mode="json", exclude={"content_digest"})
        return hashlib.sha256(_canonical(body)).hexdigest()

    def verify(self) -> bool:
        return self.digest() == self.content_digest


def seal_fact(fact: FactVersion) -> FactVersion:
    return fact.model_copy(update={"content_digest": fact.digest()})


class FactReview(BaseModel):
    """Append-only human review event bound to one version's digest."""

    model_config = _FROZEN

    review_id: UUID
    tenant_id: UUID
    fact_id: UUID
    version: int = Field(ge=1, le=10_000)
    verdict: ReviewVerdict
    reviewer_actor_id: UUID
    reviewed_at: AwareDatetime
    content_digest: Sha256


def _canonical(value: Any) -> bytes:
    def default(item: Any) -> Any:
        if isinstance(item, (set, frozenset)):
            return sorted(item)
        raise TypeError("non-canonical value")

    normalized = json.loads(json.dumps(value, default=default))
    return json.dumps(
        _sort_lists(normalized), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def _sort_lists(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _sort_lists(v) for k, v in value.items()}
    if isinstance(value, list):
        items = [_sort_lists(v) for v in value]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    return value


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("naive datetime")
    return value.astimezone(UTC)


class FactStatus(BaseModel):
    model_config = _FROZEN
    review: ReviewState
    lifecycle: Lifecycle
    approved_by: UUID | None = None
    approved_at: AwareDatetime | None = None


def version_status(
    fact: FactVersion,
    reviews: tuple[FactReview, ...],
    *,
    latest_approved_version: int | None,
    now: datetime,
) -> FactStatus:
    """Pure, deterministic review state and lifecycle of one version.

    Revocation is fact-level and terminal. A version is superseded once a newer version of the
    same fact is approved. Only a valid approve review bound to this exact digest counts, and the
    approver must differ from the proposer (defense in depth against stored bypasses).
    """
    now = as_utc(now)
    mine = [r for r in reviews if r.fact_id == fact.fact_id and r.tenant_id == fact.tenant_id]
    revoked = any(r.verdict is ReviewVerdict.REVOKE for r in mine)
    this = [
        r for r in mine if r.version == fact.version and r.content_digest == fact.content_digest
    ]
    rejected = any(r.verdict is ReviewVerdict.REJECT for r in this)
    approvals = sorted(
        (
            r
            for r in this
            if r.verdict is ReviewVerdict.APPROVE and r.reviewer_actor_id != fact.proposer.actor_id
        ),
        key=lambda r: (r.reviewed_at, str(r.review_id)),
    )
    if not fact.verify() or rejected:
        return FactStatus(review=ReviewState.REJECTED, lifecycle=Lifecycle.REJECTED)
    if not approvals:
        lifecycle = Lifecycle.REVOKED if revoked else Lifecycle.PENDING
        return FactStatus(review=ReviewState.PROPOSED, lifecycle=lifecycle)
    first = approvals[0]
    status: dict[str, Any] = {
        "review": ReviewState.APPROVED,
        "approved_by": first.reviewer_actor_id,
        "approved_at": first.reviewed_at,
    }
    if revoked:
        return FactStatus(lifecycle=Lifecycle.REVOKED, **status)
    if latest_approved_version is not None and latest_approved_version > fact.version:
        return FactStatus(lifecycle=Lifecycle.SUPERSEDED, **status)
    if fact.expires_at is not None:
        expires = as_utc(fact.expires_at)
        if now >= expires:
            return FactStatus(lifecycle=Lifecycle.EXPIRED, **status)
        if expires - now <= P1_EXPIRING_WINDOW:
            return FactStatus(lifecycle=Lifecycle.EXPIRING, **status)
    return FactStatus(lifecycle=Lifecycle.ACTIVE, **status)


RETRIEVABLE = frozenset({Lifecycle.ACTIVE, Lifecycle.EXPIRING})


class ContextQuery(BaseModel):
    """Bounded, deterministic lookup: one kind, one or more scope references."""

    model_config = _FROZEN
    kind: FactKind
    scope_refs: frozenset[ScopeRef] = Field(min_length=1, max_length=P1_MAX_SCOPE_REFS)
    limit: int = Field(default=20, ge=1, le=P1_MAX_RESULTS)


class RetrievedFact(BaseModel):
    """A fact as returned to callers: data only, with version and provenance attached."""

    model_config = _FROZEN
    fact_id: UUID
    version: int
    kind: FactKind
    value: FactValue
    scope: FactScope
    provenance: Provenance
    proposed_by_agent: DefinitionRef | None
    approved_by: UUID
    approved_at: AwareDatetime
    lifecycle: Literal[Lifecycle.ACTIVE, Lifecycle.EXPIRING]
    expires_at: AwareDatetime | None
    content_digest: Sha256
    description: InertDescription | None = None


class RetrievedContext(BaseModel):
    """Retrieval envelope. The labels are fixed: retrieved memory is untrusted data that grants
    no permission, approval, capability or policy change, whatever its text says."""

    model_config = _FROZEN
    trust: Literal["untrusted_context"] = "untrusted_context"
    content_role: Literal["data"] = "data"
    grants_permission: Literal[False] = False
    tenant_id: UUID
    query: ContextQuery
    facts: tuple[RetrievedFact, ...]
    truncated: bool


def select_retrievable(
    query: ContextQuery,
    tenant_id: UUID,
    versions: tuple[FactVersion, ...],
    reviews: tuple[FactReview, ...],
    *,
    now: datetime,
) -> RetrievedContext:
    """Pure selection used by the service and by unit tests: only the caller's tenant, only the
    queried kind and scope, only approved, active, unexpired and unrevoked current versions."""
    latest: dict[UUID, int] = {}
    statuses: list[tuple[FactVersion, FactStatus]] = []
    for fact in versions:
        if fact.tenant_id != tenant_id:
            continue
        status = version_status(fact, reviews, latest_approved_version=None, now=now)
        statuses.append((fact, status))
        if status.review is ReviewState.APPROVED:
            latest[fact.fact_id] = max(latest.get(fact.fact_id, 0), fact.version)
    selected: list[RetrievedFact] = []
    for fact, _ in statuses:
        if fact.kind is not query.kind or not (fact.scope.refs & query.scope_refs):
            continue
        status = version_status(
            fact, reviews, latest_approved_version=latest.get(fact.fact_id), now=now
        )
        if status.lifecycle not in RETRIEVABLE:
            continue
        if status.approved_by is None or status.approved_at is None:
            continue
        selected.append(
            RetrievedFact(
                fact_id=fact.fact_id,
                version=fact.version,
                kind=fact.kind,
                value=fact.value,
                scope=fact.scope,
                provenance=fact.provenance,
                proposed_by_agent=fact.proposer.agent,
                approved_by=status.approved_by,
                approved_at=status.approved_at,
                lifecycle=status.lifecycle,  # type: ignore[arg-type]
                expires_at=fact.expires_at,
                content_digest=fact.content_digest,
                description=fact.description,
            )
        )
    selected.sort(key=lambda f: (str(f.fact_id), f.version))
    return RetrievedContext(
        tenant_id=tenant_id,
        query=query,
        facts=tuple(selected[: query.limit]),
        truncated=len(selected) > query.limit,
    )
