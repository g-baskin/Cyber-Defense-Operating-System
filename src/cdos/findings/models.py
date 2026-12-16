"""ENG-015 finding contracts.

A finding records one evidence-backed telemetry gap for a tenant, scope and window. It is
derived only from sealed ENG-014 health assessments (plus inventory owner state and catalog
review status as named context) and never states that anything is secure, compliant or free of
threats: the absence of a finding is not evidence of absence of a gap or an attack.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from cdos.evidence.models import Digest, sha256_hex

GENERATOR_VERSION = "eng015-findings-1"
SEVERITY_RULE_VERSION = "eng015-severity-1"
FINDING_NAMESPACE = UUID("6b1d7f0e-2c8a-5f43-9e0b-0e15f1d1a015")

# Generated wording must never assert a security, compliance or threat conclusion. The check
# is deliberately broad (it also rejects negated uses) so templates stay neutral.
FORBIDDEN_WORDING = re.compile(
    r"\b(secure[d]?|securely|compliant|compliance|no threats?|threat[- ]free|safe|"
    r"certified|guaranteed)\b",
    re.IGNORECASE,
)

Subject = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:\[\]-]{1,120}$")]
Note = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9 .,_:()/-]{1,200}$")]
FactValue = int | str | None


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FindingKind(StrEnum):
    SOURCE_NOT_OBSERVED_VERIFIED_ZERO = "source_not_observed_verified_zero"
    SOURCE_OBSERVATION_UNKNOWN = "source_observation_unknown"
    FIELD_REQUIRED_MISSING = "field_required_missing"
    TIME_QUALITY_DEFECT = "time_quality_defect"
    STALE_AGAINST_CADENCE = "stale_against_cadence"
    COVERAGE_GAP = "coverage_gap"
    OWNERSHIP_UNASSIGNED = "ownership_unassigned"
    MAPPING_CANDIDATE_UNREVIEWED = "mapping_candidate_unreviewed"


class Severity(StrEnum):
    """Triage priority for a telemetry gap; not a risk rating or a threat verdict."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# Documented deterministic rule (eng015-severity-1): severity depends only on the kind.
# high   = verified absence or staleness of expected telemetry
# medium = unverifiable observation, data-quality defects or an incomplete covered population
# low    = governance gaps (owner, mapping review) that do not by themselves remove telemetry
SEVERITY_RULE: dict[FindingKind, Severity] = {
    FindingKind.SOURCE_NOT_OBSERVED_VERIFIED_ZERO: Severity.HIGH,
    FindingKind.STALE_AGAINST_CADENCE: Severity.HIGH,
    FindingKind.SOURCE_OBSERVATION_UNKNOWN: Severity.MEDIUM,
    FindingKind.FIELD_REQUIRED_MISSING: Severity.MEDIUM,
    FindingKind.TIME_QUALITY_DEFECT: Severity.MEDIUM,
    FindingKind.COVERAGE_GAP: Severity.MEDIUM,
    FindingKind.OWNERSHIP_UNASSIGNED: Severity.LOW,
    FindingKind.MAPPING_CANDIDATE_UNREVIEWED: Severity.LOW,
}


class FindingStatus(StrEnum):
    OPEN = "open"
    ACCEPTED_RISK = "accepted_risk"
    RESOLVED = "resolved"
    NOT_APPLICABLE = "not_applicable"


class StatusReason(StrEnum):
    RISK_ACCEPTED_BY_OWNER = "risk_accepted_by_owner"
    REMEDIATION_VERIFIED = "remediation_verified"
    OUT_OF_SCOPE_CONFIRMED = "out_of_scope_confirmed"
    SOURCE_RETIRED = "source_retired"
    REOPENED_FOR_REVIEW = "reopened_for_review"


STATUS_REASONS: dict[FindingStatus, frozenset[StatusReason]] = {
    FindingStatus.ACCEPTED_RISK: frozenset({StatusReason.RISK_ACCEPTED_BY_OWNER}),
    FindingStatus.RESOLVED: frozenset({StatusReason.REMEDIATION_VERIFIED}),
    FindingStatus.NOT_APPLICABLE: frozenset(
        {StatusReason.OUT_OF_SCOPE_CONFIRMED, StatusReason.SOURCE_RETIRED}
    ),
    FindingStatus.OPEN: frozenset({StatusReason.REOPENED_FOR_REVIEW}),
}


def transition_allowed(current: FindingStatus, target: FindingStatus) -> bool:
    """open -> any closed status; any closed status -> open (reopen). Nothing else."""
    if current is FindingStatus.OPEN:
        return target is not FindingStatus.OPEN
    return target is FindingStatus.OPEN


def check_wording(text: str) -> str:
    if FORBIDDEN_WORDING.search(text):
        raise ValueError("generated text must not assert a security or compliance conclusion")
    return text


class FindingProvenance(_Frozen):
    generator: str = GENERATOR_VERSION
    severity_rule: str = SEVERITY_RULE_VERSION
    evaluator: str
    profile_id: str | None
    profile_revision: int | None
    profile_digest: str | None
    mapping_id: str | None
    mapping_revision: int | None
    mapping_digest: str | None
    schema_version: str | None
    assessment_digests: tuple[Digest, ...] = Field(min_length=1, max_length=100)
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=100)
    """Generated IDs of the sealed assessments; excluded from the finding ID."""


class Finding(_Frozen):
    finding_id: UUID
    tenant_id: UUID
    kind: FindingKind
    severity: Severity
    window_start: AwareDatetime
    window_end: AwareDatetime
    reference_time: AwareDatetime
    source_id: UUID | None
    """None only for scope-level coverage gaps."""
    owner_status: Literal["assigned", "unassigned", "unknown"]
    owner_id: UUID | None
    subject: Subject
    rationale: str = Field(min_length=1, max_length=400)
    facts: dict[str, FactValue] = Field(max_length=16)
    limitations: tuple[str, ...] = Field(min_length=1, max_length=12)
    provenance: FindingProvenance

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.severity is not SEVERITY_RULE[self.kind]:
            raise ValueError("severity must follow the documented rule")
        if (self.source_id is None) != (self.kind is FindingKind.COVERAGE_GAP):
            raise ValueError("only coverage gaps are scope-level")
        if (self.owner_status == "assigned") != (self.owner_id is not None):
            raise ValueError("owner status and owner reference disagree")
        check_wording(self.rationale)
        for limitation in self.limitations:
            check_wording(limitation)
        if self.finding_id != finding_id_for(self):
            raise ValueError("finding ID must be derived from content")
        return self


def identity_content(values: dict[str, Any]) -> dict[str, Any]:
    """Content that determines a finding ID: everything except generated evidence IDs."""
    content = {key: value for key, value in values.items() if key != "finding_id"}
    provenance = dict(content["provenance"])
    provenance.pop("evidence_ids", None)
    content["provenance"] = provenance
    return content


def finding_id_for(finding: Finding | dict[str, Any]) -> UUID:
    values = finding.model_dump(mode="json") if isinstance(finding, Finding) else dict(finding)
    return uuid.uuid5(FINDING_NAMESPACE, sha256_hex(identity_content(values)))


class StatusChange(_Frozen):
    """Caller-supplied status change; actor and time are server-derived."""

    finding_id: UUID
    to_status: FindingStatus
    reason: StatusReason
    note: Note | None = None
    evidence_id: UUID | None = None
    expected_sequence: int = Field(ge=0)
    """Number of prior status events the caller saw (optimistic concurrency)."""

    @model_validator(mode="after")
    def _reason_matches(self) -> Self:
        if self.reason not in STATUS_REASONS[self.to_status]:
            raise ValueError("reason does not match status")
        return self


class StatusEvent(_Frozen):
    tenant_id: UUID
    finding_id: UUID
    sequence: int = Field(ge=1)
    from_status: FindingStatus
    to_status: FindingStatus
    reason: StatusReason
    note: Note | None = None
    evidence_id: UUID | None
    actor_id: UUID | None = None
    membership_id: UUID | None = None
    recorded_at: AwareDatetime
    redacted: bool = False
    """True on read views below confidential clearance: actor, membership and note removed."""

    @model_validator(mode="after")
    def _actor(self) -> Self:
        if self.redacted:
            if self.actor_id or self.membership_id or self.note:
                raise ValueError("redacted events carry no actor or note")
        elif self.actor_id is None or self.membership_id is None:
            raise ValueError("status events need a human actor")
        return self


class FindingView(_Frozen):
    finding: Finding
    events: tuple[StatusEvent, ...]

    @property
    def status(self) -> FindingStatus:
        return self.events[-1].to_status if self.events else FindingStatus.OPEN

    @property
    def last_event(self) -> StatusEvent | None:
        return self.events[-1] if self.events else None


def as_utc_iso(value: datetime) -> str:
    return value.isoformat()
