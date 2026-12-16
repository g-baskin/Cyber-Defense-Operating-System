"""Human confirmation or override of a format proposal (ENG-018, V03).

The record is typed and validated here; ``cdos.onboarding.service`` persists it through the
audited ENG-005 path (the in-memory record keeps ``persisted`` and ``audit_recorded`` False).
Agents and services cannot confirm, override or reject a proposal; no model participates.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .limits import MAX_REASON_LENGTH
from .models import (
    ClassificationResult,
    ClassificationStatus,
    OnboardingErrorCode,
    SampleFormat,
    UnknownReason,
)
from .text import is_control


class ActorKind(StrEnum):
    HUMAN = "human"
    SERVICE = "service"
    AGENT = "agent"


class DecisionAction(StrEnum):
    CONFIRM = "confirm"
    OVERRIDE = "override"
    REJECT = "reject"


class DecisionErrorCode(StrEnum):
    ACTOR_NOT_HUMAN = "actor_not_human"
    CONFIRM_REQUIRES_CLASSIFIED = "confirm_requires_classified"
    OVERRIDE_REQUIRES_FORMAT = "override_requires_format"
    OVERRIDE_SAME_AS_PROPOSED = "override_same_as_proposed"
    OVERRIDE_NOT_SUPPORTED_BY_EVIDENCE = "override_not_supported_by_evidence"
    UNEXPECTED_FORMAT = "unexpected_format"
    SAMPLE_REJECTED = "sample_rejected"
    REASON_REQUIRED = "reason_required"
    REASON_INVALID = "reason_invalid"
    TIMESTAMP_NOT_UTC = "timestamp_not_utc"
    # Catalog-first path (V03).
    CATALOG_NOT_DOCUMENTED = "catalog_not_documented"
    FORMAT_NOT_DOCUMENTED = "format_not_documented"
    FORMAT_REQUIRED = "format_required"
    CATALOG_SAMPLE_MISMATCH = "catalog_sample_mismatch"
    ACTION_NOT_SUPPORTED = "action_not_supported"


class DecisionError(ValueError):
    def __init__(self, code: DecisionErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


class DecisionActor(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    actor_id: str = Field(min_length=1, max_length=200)
    tenant_id: str = Field(min_length=1, max_length=200)
    kind: ActorKind


class OnboardingProposal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    classifier_version: str
    sample_sha256: str | None
    status: ClassificationStatus
    proposed_format: SampleFormat | None
    unknown_reason: UnknownReason | None
    error_code: OnboardingErrorCode | None
    candidate_confidence: tuple[tuple[SampleFormat, float], ...]

    @classmethod
    def from_result(cls, result: ClassificationResult) -> OnboardingProposal:
        return cls(
            classifier_version=result.classifier_version,
            sample_sha256=result.sample_sha256,
            status=result.status,
            proposed_format=result.proposed_format,
            unknown_reason=result.unknown_reason,
            error_code=result.error_code,
            candidate_confidence=tuple((c.format, c.confidence) for c in result.candidates),
        )


class OnboardingDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    proposal: OnboardingProposal
    action: DecisionAction
    selected_format: SampleFormat | None
    actor: DecisionActor
    reason: str = Field(min_length=1, max_length=MAX_REASON_LENGTH)
    decided_at: AwareDatetime
    persisted: Literal[False] = False
    audit_recorded: Literal[False] = False


def validate_decider(actor: DecisionActor, reason: str, decided_at: datetime) -> str:
    """Shared human-only, UTC and reason checks; returns the cleaned reason."""
    if actor.kind is not ActorKind.HUMAN:
        raise DecisionError(DecisionErrorCode.ACTOR_NOT_HUMAN)
    if decided_at.tzinfo is None or decided_at.utcoffset() != timedelta(0):
        raise DecisionError(DecisionErrorCode.TIMESTAMP_NOT_UTC)
    cleaned = reason.strip()
    if not cleaned:
        raise DecisionError(DecisionErrorCode.REASON_REQUIRED)
    if len(cleaned) > MAX_REASON_LENGTH or any(is_control(char) for char in cleaned):
        raise DecisionError(DecisionErrorCode.REASON_INVALID)
    return cleaned


def decide(
    result: ClassificationResult,
    *,
    actor: DecisionActor,
    action: DecisionAction,
    reason: str,
    decided_at: datetime,
    selected_format: SampleFormat | None = None,
) -> OnboardingDecision:
    """Validate a human decision on a proposal; raises ``DecisionError`` with a stable code."""

    cleaned = validate_decider(actor, reason, decided_at)

    if action is DecisionAction.CONFIRM:
        if result.status is not ClassificationStatus.CLASSIFIED:
            raise DecisionError(DecisionErrorCode.CONFIRM_REQUIRES_CLASSIFIED)
        if selected_format not in (None, result.proposed_format):
            raise DecisionError(DecisionErrorCode.UNEXPECTED_FORMAT)
        selected_format = result.proposed_format
    elif action is DecisionAction.OVERRIDE:
        if result.status is ClassificationStatus.REJECTED:
            raise DecisionError(DecisionErrorCode.SAMPLE_REJECTED)
        if selected_format is None:
            raise DecisionError(DecisionErrorCode.OVERRIDE_REQUIRES_FORMAT)
        if selected_format == result.proposed_format:
            raise DecisionError(DecisionErrorCode.OVERRIDE_SAME_AS_PROPOSED)
        supported = {c.format for c in result.candidates if c.confidence > 0}
        if selected_format not in supported:
            raise DecisionError(DecisionErrorCode.OVERRIDE_NOT_SUPPORTED_BY_EVIDENCE)
    elif selected_format is not None:
        raise DecisionError(DecisionErrorCode.UNEXPECTED_FORMAT)

    return OnboardingDecision(
        proposal=OnboardingProposal.from_result(result),
        action=action,
        selected_format=selected_format,
        actor=actor,
        reason=cleaned,
        decided_at=decided_at,
    )
