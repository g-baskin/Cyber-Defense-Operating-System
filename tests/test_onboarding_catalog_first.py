"""V03 catalog-first onboarding over the ENG-011 inventory (TEL-003). Synthetic only.

The pinned catalog profile is the first source of truth; a sample may corroborate it but never
silently replace it. Unknown or unreviewed catalog entries fall back to sample-first.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from health_support import promoted, source

from cdos.catalog import ReviewStatus
from cdos.catalog.models import NativeFormat
from cdos.inventory.models import Eligibility, EligibilityReason
from cdos.onboarding import (
    ActorKind,
    DecisionAction,
    DecisionActor,
    DecisionError,
    DecisionErrorCode,
    SampleFormat,
    classify_sample,
)
from cdos.onboarding.catalog_first import (
    ADMISSIBLE_FORMATS,
    CatalogStatus,
    CatalogUnknownReason,
    catalog_first_proposal,
    decide_catalog_first,
)

CATALOG, PROFILE, MAPPING = promoted()
F09 = Path(__file__).resolve().parents[1] / "fixtures/samples/f09"
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
HUMAN = DecisionActor(actor_id="a.admin", tenant_id="tenant-a", kind=ActorKind.HUMAN)
E = DecisionErrorCode


def documented() -> Any:
    return catalog_first_proposal(source(), PROFILE, lookup_complete=True)


def sample(name: str) -> Any:
    return classify_sample((F09 / name).read_bytes())


def decide(**overrides: Any) -> Any:
    values: dict[str, Any] = {
        "actor": HUMAN,
        "action": DecisionAction.CONFIRM,
        "reason": "catalog profile matches the declared source",
        "decided_at": NOW,
    }
    values.update(overrides)
    proposal = values.pop("proposal", None) or documented()
    return decide_catalog_first(proposal, **values)


def test_approved_pinned_profile_gives_a_documented_proposal() -> None:
    record = source()
    proposal = documented()
    assert proposal.status is CatalogStatus.DOCUMENTED and proposal.unknown_reason is None
    assert (proposal.source_id, proposal.tenant_id) == (record.source_id, record.tenant_id)
    assert (proposal.profile_id, proposal.profile_revision) == (PROFILE.profile_id, 2)
    assert proposal.native_format is NativeFormat.JSON
    assert proposal.admissible_formats == (SampleFormat.JSON_OBJECT, SampleFormat.NDJSON)


def test_every_native_format_maps_to_documented_sample_formats() -> None:
    assert set(ADMISSIBLE_FORMATS) == set(NativeFormat)
    covered = {f for formats in ADMISSIBLE_FORMATS.values() for f in formats}
    assert covered == set(SampleFormat)


@pytest.mark.parametrize(
    ("record", "profile", "complete", "reason"),
    [
        (
            source(eligibility=Eligibility.INELIGIBLE, reason=EligibilityReason.OUT_OF_SCOPE),
            PROFILE,
            True,
            CatalogUnknownReason.SOURCE_NOT_ELIGIBLE,
        ),
        (source(), PROFILE, False, CatalogUnknownReason.LOOKUP_INCOMPLETE),
        (source(), None, True, CatalogUnknownReason.PROFILE_NOT_FOUND),
        (
            source(),
            PROFILE.model_copy(update={"revision": 3}),
            True,
            CatalogUnknownReason.PROFILE_NOT_FOUND,
        ),
        (
            source(),
            PROFILE.model_copy(
                update={
                    "review": PROFILE.review.model_copy(update={"status": ReviewStatus.CANDIDATE})
                }
            ),
            True,
            CatalogUnknownReason.PROFILE_NOT_APPROVED,
        ),
    ],
)
def test_unknown_catalog_never_proposes_a_format(
    record: Any, profile: Any, complete: bool, reason: CatalogUnknownReason
) -> None:
    proposal = catalog_first_proposal(record, profile, lookup_complete=complete)
    assert proposal.status is CatalogStatus.UNKNOWN and proposal.unknown_reason is reason
    assert proposal.native_format is None and proposal.admissible_formats == ()
    with pytest.raises(DecisionError) as error:
        decide(proposal=proposal, selected_format=SampleFormat.JSON_OBJECT)
    assert error.value.code is E.CATALOG_NOT_DOCUMENTED
    # Rejecting an unknown proposal is allowed and selects nothing.
    rejected = decide(proposal=proposal, action=DecisionAction.REJECT)
    assert rejected.selected_format is None


def test_confirm_with_a_corroborating_sample_selects_the_observed_format() -> None:
    corroborating = sample("positive/network-events.ndjson")
    decision = decide(sample=corroborating)
    assert decision.selected_format is SampleFormat.NDJSON
    assert decision.sample_sha256 == corroborating.sample_sha256
    assert decision.classifier_version == corroborating.classifier_version


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        # Two admissible formats and no sample: the human must choose.
        ({}, E.FORMAT_REQUIRED),
        ({"selected_format": SampleFormat.CSV}, E.FORMAT_NOT_DOCUMENTED),
        ({"sample": "positive/auth-events.csv"}, E.CATALOG_SAMPLE_MISMATCH),
        (
            {"sample": "positive/auth-event.json", "selected_format": SampleFormat.NDJSON},
            E.CATALOG_SAMPLE_MISMATCH,
        ),
        ({"action": DecisionAction.OVERRIDE}, E.ACTION_NOT_SUPPORTED),
        (
            {"action": DecisionAction.REJECT, "selected_format": SampleFormat.NDJSON},
            E.UNEXPECTED_FORMAT,
        ),
        ({"actor": HUMAN.model_copy(update={"kind": ActorKind.AGENT})}, E.ACTOR_NOT_HUMAN),
        ({"actor": HUMAN.model_copy(update={"kind": ActorKind.SERVICE})}, E.ACTOR_NOT_HUMAN),
        ({"decided_at": NOW.astimezone(timezone(timedelta(hours=1)))}, E.TIMESTAMP_NOT_UTC),
        ({"reason": "   "}, E.REASON_REQUIRED),
        ({"reason": "bad\x07reason"}, E.REASON_INVALID),
    ],
)
def test_invalid_catalog_decisions_fail_with_stable_codes(
    overrides: dict[str, Any], code: DecisionErrorCode
) -> None:
    if isinstance(overrides.get("sample"), str):
        overrides = {**overrides, "sample": sample(overrides["sample"])}
    with pytest.raises(DecisionError) as error:
        decide(**overrides)
    assert error.value.code is code


def test_ambiguous_or_malformed_sample_does_not_block_an_explicit_documented_choice() -> None:
    for name in ("negative/ambiguous-mixed.log", "negative/malformed-truncated.json"):
        unclear = sample(name)
        decision = decide(sample=unclear, selected_format=SampleFormat.JSON_OBJECT)
        # The unclear sample is recorded by digest but never chooses the format.
        assert decision.selected_format is SampleFormat.JSON_OBJECT
        assert decision.sample_sha256 == unclear.sample_sha256


def test_single_admissible_format_is_selected_without_a_sample() -> None:
    csv_profile = PROFILE.model_copy(update={"native_format": NativeFormat.CSV})
    proposal = catalog_first_proposal(source(), csv_profile, lookup_complete=True)
    assert decide(proposal=proposal).selected_format is SampleFormat.CSV
