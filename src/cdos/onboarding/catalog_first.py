"""Catalog-first onboarding over the ENG-011 inventory (V03, TEL-003).

A source whose pinned catalog profile is approved gets a documented proposal: the profile's
native format narrowed to the sample formats it admits. Anything else (ineligible source,
incomplete lookup, missing or unreviewed profile) is ``catalog_unknown`` and the operator falls
back to sample-first classification. A sample, when supplied, can only corroborate the catalog;
a contradicting sample is refused rather than mapped. Pure: no I/O, clock or model.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from cdos.catalog import ReviewStatus
from cdos.catalog.models import NativeFormat, ProfileVersion
from cdos.inventory.models import Eligibility, SourceRecord

from .decision import (
    DecisionAction,
    DecisionActor,
    DecisionError,
    DecisionErrorCode,
    validate_decider,
)
from .limits import MAX_REASON_LENGTH
from .models import ClassificationResult, ClassificationStatus, SampleFormat

ADMISSIBLE_FORMATS = MappingProxyType(
    {
        NativeFormat.JSON: (SampleFormat.JSON_OBJECT, SampleFormat.NDJSON),
        NativeFormat.CSV: (SampleFormat.CSV,),
        NativeFormat.SYSLOG: (SampleFormat.SYSLOG_RFC5424, SampleFormat.SYSLOG_RFC3164),
        NativeFormat.KEY_VALUE: (SampleFormat.KEY_VALUE,),
    }
)


class CatalogStatus(StrEnum):
    DOCUMENTED = "catalog_documented"
    UNKNOWN = "catalog_unknown"


class CatalogUnknownReason(StrEnum):
    SOURCE_NOT_ELIGIBLE = "source_not_eligible"
    LOOKUP_INCOMPLETE = "catalog_lookup_incomplete"
    PROFILE_NOT_FOUND = "profile_not_found"
    PROFILE_NOT_APPROVED = "profile_not_approved"


class CatalogFirstProposal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    source_id: UUID
    source_row_version: int = Field(ge=1)
    profile_id: str
    profile_revision: int = Field(ge=1)
    status: CatalogStatus
    unknown_reason: CatalogUnknownReason | None = None
    native_format: NativeFormat | None = None
    admissible_formats: tuple[SampleFormat, ...] = ()


class CatalogFirstDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    proposal: CatalogFirstProposal
    action: DecisionAction
    selected_format: SampleFormat | None
    actor: DecisionActor
    reason: str = Field(min_length=1, max_length=MAX_REASON_LENGTH)
    decided_at: AwareDatetime
    classifier_version: str | None = None
    sample_sha256: str | None = None


def catalog_first_proposal(
    source: SourceRecord, profile: ProfileVersion | None, *, lookup_complete: bool
) -> CatalogFirstProposal:
    """Propose from the source's catalog pin; never guesses a format the catalog lacks."""

    def proposal(
        status: CatalogStatus,
        reason: CatalogUnknownReason | None = None,
        native: NativeFormat | None = None,
    ) -> CatalogFirstProposal:
        return CatalogFirstProposal(
            tenant_id=source.tenant_id,
            source_id=source.source_id,
            source_row_version=source.row_version,
            profile_id=source.profile_id,
            profile_revision=source.profile_revision,
            status=status,
            unknown_reason=reason,
            native_format=native,
            admissible_formats=ADMISSIBLE_FORMATS[native] if native is not None else (),
        )

    def unknown(reason: CatalogUnknownReason) -> CatalogFirstProposal:
        return proposal(CatalogStatus.UNKNOWN, reason)

    if source.eligibility is not Eligibility.ELIGIBLE:
        return unknown(CatalogUnknownReason.SOURCE_NOT_ELIGIBLE)
    if not lookup_complete:
        return unknown(CatalogUnknownReason.LOOKUP_INCOMPLETE)
    if profile is None or (profile.profile_id, profile.revision) != (
        source.profile_id,
        source.profile_revision,
    ):
        return unknown(CatalogUnknownReason.PROFILE_NOT_FOUND)
    if profile.review.status is not ReviewStatus.APPROVED:
        return unknown(CatalogUnknownReason.PROFILE_NOT_APPROVED)
    return proposal(CatalogStatus.DOCUMENTED, native=profile.native_format)


def decide_catalog_first(
    proposal: CatalogFirstProposal,
    *,
    actor: DecisionActor,
    action: DecisionAction,
    reason: str,
    decided_at: datetime,
    selected_format: SampleFormat | None = None,
    sample: ClassificationResult | None = None,
) -> CatalogFirstDecision:
    """Validate a human confirm/reject of a catalog proposal; raises ``DecisionError``."""

    cleaned = validate_decider(actor, reason, decided_at)
    if action is DecisionAction.OVERRIDE:
        # Overrides need sample evidence and use the sample-first path.
        raise DecisionError(DecisionErrorCode.ACTION_NOT_SUPPORTED)
    if action is DecisionAction.REJECT:
        if selected_format is not None:
            raise DecisionError(DecisionErrorCode.UNEXPECTED_FORMAT)
    else:
        if proposal.status is not CatalogStatus.DOCUMENTED:
            raise DecisionError(DecisionErrorCode.CATALOG_NOT_DOCUMENTED)
        admissible = proposal.admissible_formats
        observed = (
            sample.proposed_format
            if sample is not None and sample.status is ClassificationStatus.CLASSIFIED
            else None
        )
        if observed is not None and observed not in admissible:
            raise DecisionError(DecisionErrorCode.CATALOG_SAMPLE_MISMATCH)
        if selected_format is None:
            selected_format = observed or (admissible[0] if len(admissible) == 1 else None)
        if selected_format is None:
            raise DecisionError(DecisionErrorCode.FORMAT_REQUIRED)
        if selected_format not in admissible:
            raise DecisionError(DecisionErrorCode.FORMAT_NOT_DOCUMENTED)
        if observed is not None and selected_format != observed:
            raise DecisionError(DecisionErrorCode.CATALOG_SAMPLE_MISMATCH)
    return CatalogFirstDecision(
        proposal=proposal,
        action=action,
        selected_format=selected_format,
        actor=actor,
        reason=cleaned,
        decided_at=decided_at,
        classifier_version=sample.classifier_version if sample is not None else None,
        sample_sha256=sample.sample_sha256 if sample is not None else None,
    )
