"""ENG-042 management metrics tests (synthetic only, no database).

Trace: ENG-042; UI-002 (metrics API portion; the Management screen is a follow-up); S01
(cross-tenant), S12 (authorization identical to the underlying reads). Oracles are hand-derived
from the synthetic records below; they are not computed by the code under test.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid5

import pytest
import test_attack_coverage as ac
import test_detection_applicability as da
import test_workspace_api as wa
from findings_support import assess, src
from health_support import clean_records, f05_records
from pydantic import ValidationError

from cdos.cases.models import (
    ActorKind,
    Case,
    CaseState,
    Confidence,
    Determination,
    EvidenceCitation,
    ReviewDecision,
    TimelineEvent,
    TimelineKind,
    Verdict,
    VerdictReview,
)
from cdos.cases.models import Severity as CaseSeverity
from cdos.connectors.results import QueryState
from cdos.detection.coverage import build_attack_assurance
from cdos.domain.identity import TenantResource
from cdos.evidence.models import (
    Classification,
    SealedEvidence,
    clearance_for,
    compute_record_digest,
    verify_integrity,
)
from cdos.findings.models import (
    SEVERITY_RULE,
    Finding,
    FindingKind,
    FindingProvenance,
    FindingStatus,
    FindingView,
    StatusEvent,
    StatusReason,
    finding_id_for,
)
from cdos.health import HealthAssessment, assessment_draft
from cdos.health.reader import HealthRecordInvalid
from cdos.metrics import (
    Area,
    AreaState,
    MetricsInputs,
    MetricWindow,
    compute_area,
    summarize,
    summary_digest,
)
from cdos.policy.engine import Operation, PolicyRequest, constraints_for, evaluate

A, B = da.TENANT_A, da.TENANT_B
NS = UUID("42000000-0000-4000-8000-000000000042")
DAY = datetime(2026, 1, 15, tzinfo=UTC)
WINDOW = MetricWindow(start=DAY, end=DAY + timedelta(days=1))
ACTOR = UUID("42000000-0000-4000-8000-0000000000a1")
REVIEWER = UUID("42000000-0000-4000-8000-0000000000a2")
OWNER = UUID("42000000-0000-4000-8000-0000000000a3")
S1, S2, S3, S4 = (uuid5(NS, f"source-{n}") for n in range(1, 5))
FULL = Classification.RESTRICTED
FORBIDDEN = re.compile(
    r"\b(secure[d]?|compliant|compliance|covered|detected|protected|safe|certified)\b", re.I
)


def at(hours: float, day: int = 0) -> datetime:
    return DAY + timedelta(days=day, hours=hours)


# -- sealed health evidence ------------------------------------------------------------------------
_SEQ = iter(range(1, 10_000))


def health(
    source_id: UUID,
    kind: str,
    *,
    shift_hours: int = 0,
    classification: Classification = Classification.INTERNAL,
    tenant: UUID = A,
) -> SealedEvidence:
    states = {
        "clean": (QueryState.COMPLETE, clean_records(5)),
        "f05": (QueryState.COMPLETE, f05_records()),
        "zero": (QueryState.COMPLETE, None),
        "denied": (QueryState.DENIED, None),
    }
    state, natives = states[kind]
    base = assess(src(tenant, str(source_id)), state, natives)
    shift = timedelta(hours=shift_hours)
    assessment = HealthAssessment.model_validate(
        base.model_dump()
        | {
            "window_start": base.window_start + shift,
            "window_end": base.window_end + shift,
            "reference_time": base.reference_time + shift,
        }
    )
    draft = assessment_draft(assessment, job_id=NS, classification=classification)
    n = next(_SEQ)
    values: dict[str, Any] = {
        "tenant_id": tenant,
        "evidence_id": uuid5(NS, f"evidence-{n}"),
        "version": 1,
        "supersedes_id": None,
        "kind": draft.kind,
        "classification": draft.classification,
        "job_id": draft.job_id,
        "profile_version": draft.profile_version,
        "mapping_version": draft.mapping_version,
        "schema_version": draft.schema_version,
        "source_ref": draft.source_ref,
        "window_start": draft.window_start,
        "window_end": draft.window_end,
        "redaction_state": "not_redacted",
        "redaction_ruleset": None,
        "redactions": (),
        "legal_hold": False,
        "retention_class": draft.retention_class,
        "content": draft.content,
        "content_digest": __import__("cdos.evidence.models").evidence.models.sha256_hex(
            draft.content
        ),
        "sealed_by": ACTOR,
        "sealed_at": at(20) + timedelta(seconds=n),
        "record_digest": "0" * 64,
    }
    unsigned = SealedEvidence.model_validate(values)
    record = SealedEvidence.model_validate(
        values | {"record_digest": compute_record_digest(unsigned.label())}
    )
    assert verify_integrity(record)
    return record


# Window 12:00-12:30: S1 clean (observed yes, adequate yes), S2 complete zero (no, unknown),
# S3 denied (unknown, unknown). Window 13:00-13:30: S1 sealed twice (f05 then clean: the later
# seal wins), S2 clean, S3 f05 (yes, no) sealed confidential.
HEALTH = (
    health(S1, "clean"),
    health(S2, "zero"),
    health(S3, "denied"),
    health(S1, "f05", shift_hours=1),
    health(S1, "clean", shift_hours=1),
    health(S2, "clean", shift_hours=1),
    health(S3, "f05", shift_hours=1, classification=Classification.CONFIDENTIAL),
)


# -- findings -------------------------------------------------------------------------------------
def finding(
    n: int, kind: FindingKind, owner: str, reference: datetime, tenant: UUID = A
) -> Finding:
    values: dict[str, Any] = {
        "tenant_id": tenant,
        "kind": kind,
        "severity": SEVERITY_RULE[kind],
        "window_start": reference - timedelta(minutes=30),
        "window_end": reference,
        "reference_time": reference,
        "source_id": uuid5(NS, f"finding-source-{n}"),
        "owner_status": owner,
        "owner_id": OWNER if owner == "assigned" else None,
        "subject": f"source:f{n}",
        "rationale": "Synthetic telemetry gap recorded for metric tests.",
        "facts": {},
        "limitations": ("Synthetic metric test record.",),
        "provenance": FindingProvenance(
            evaluator="eng021-health-2",
            profile_id=None,
            profile_revision=None,
            profile_digest=None,
            mapping_id=None,
            mapping_revision=None,
            mapping_digest=None,
            schema_version=None,
            assessment_digests=(f"{n:064x}",),
            evidence_ids=(uuid5(NS, f"finding-evidence-{n}"),),
        ),
    }
    draft = Finding.model_construct(finding_id=UUID(int=0), **values)
    return Finding(finding_id=finding_id_for(draft), **values)


def event(
    f: Finding, seq: int, to: FindingStatus, reason: StatusReason, when: datetime
) -> StatusEvent:
    return StatusEvent(
        tenant_id=f.tenant_id,
        finding_id=f.finding_id,
        sequence=seq,
        from_status=FindingStatus.OPEN,
        to_status=to,
        reason=reason,
        evidence_id=None,
        actor_id=ACTOR,
        membership_id=ACTOR,
        recorded_at=when,
    )


F1 = finding(1, FindingKind.SOURCE_NOT_OBSERVED_VERIFIED_ZERO, "assigned", at(12.5))
F2 = finding(2, FindingKind.OWNERSHIP_UNASSIGNED, "unassigned", at(12.5))
F3 = finding(3, FindingKind.FIELD_REQUIRED_MISSING, "assigned", at(12.5))
F4 = finding(4, FindingKind.TIME_QUALITY_DEFECT, "assigned", at(12.5))
F5 = finding(5, FindingKind.STALE_AGAINST_CADENCE, "assigned", at(6, day=1))
F6 = finding(6, FindingKind.TIME_QUALITY_DEFECT, "unknown", at(12.5))
FINDINGS = (
    # Resolved only after the window end, so still open as of the end.
    FindingView(
        finding=F1,
        events=(
            event(F1, 1, FindingStatus.RESOLVED, StatusReason.REMEDIATION_VERIFIED, at(2, day=1)),
        ),
    ),
    FindingView(finding=F2, events=()),
    FindingView(
        finding=F3,
        events=(event(F3, 1, FindingStatus.RESOLVED, StatusReason.REMEDIATION_VERIFIED, at(14.5)),),
    ),
    FindingView(
        finding=F4,
        events=(
            event(F4, 1, FindingStatus.ACCEPTED_RISK, StatusReason.RISK_ACCEPTED_BY_OWNER, at(13)),
        ),
    ),
    FindingView(finding=F5, events=()),  # recorded after the window end: excluded
)


# -- cases ---------------------------------------------------------------------------------------
RATIONALE = "Synthetic alert matches the cited flow summary within the alert window."


def case(
    n: int,
    created: datetime,
    statuses: tuple[tuple[str, datetime], ...] = (),
    verdict: tuple[Determination, ReviewDecision | None, datetime] | None = None,
    tenant: UUID = A,
) -> CaseState:
    case_id = uuid5(NS, f"case-{n}")
    timeline = [
        TimelineEvent(
            tenant_id=tenant,
            case_id=case_id,
            sequence=1,
            kind=TimelineKind.CASE_OPENED,
            actor_id=ACTOR,
            actor_kind=ActorKind.HUMAN,
            ref_id=None,
            value="open",
            recorded_at=created,
        )
    ]
    for value, when in statuses:
        timeline.append(
            TimelineEvent(
                tenant_id=tenant,
                case_id=case_id,
                sequence=len(timeline) + 1,
                kind=TimelineKind.STATUS_CHANGED,
                actor_id=ACTOR,
                actor_kind=ActorKind.HUMAN,
                ref_id=None,
                value=value,
                recorded_at=when,
            )
        )
    verdicts: tuple[Verdict, ...] = ()
    reviews: tuple[VerdictReview, ...] = ()
    if verdict is not None:
        determination, decision, when = verdict
        verdict_id = uuid5(NS, f"verdict-{n}")
        verdicts = (
            Verdict(
                tenant_id=tenant,
                verdict_id=verdict_id,
                case_id=case_id,
                determination=determination,
                confidence=Confidence.MEDIUM,
                rationale_summary=RATIONALE,
                evidence=(
                    EvidenceCitation(evidence_id=uuid5(NS, f"cite-{n}"), content_digest="c" * 64),
                ),
                author_id=ACTOR,
                author_kind=ActorKind.HUMAN,
                agent_ref=None,
                created_at=when,
            ),
        )
        if decision is not None:
            reviews = (
                VerdictReview(
                    tenant_id=tenant,
                    verdict_id=verdict_id,
                    reviewer_id=REVIEWER,
                    decision=decision,
                    reviewed_at=when,
                ),
            )
    return CaseState(
        case=Case(
            tenant_id=tenant,
            case_id=case_id,
            title=f"Synthetic case {n:02d}",
            severity=CaseSeverity.MEDIUM,
            created_by=ACTOR,
            created_at=created,
        ),
        links=(),
        alerts=(),
        timeline=tuple(timeline),
        verdicts=verdicts,
        reviews=reviews,
        answers=(),
    )


CASES = (
    # C1: 09:00 -> closed 11:00 (7200 s), confirmed true positive.
    case(
        1,
        at(9),
        (("closed", at(11)),),
        (Determination.TRUE_POSITIVE, ReviewDecision.CONFIRM, at(10.5)),
    ),
    # C2: 10:00 -> investigating 10:30 -> closed 16:00 (21600 s), no verdict.
    case(2, at(10), (("investigating", at(10.5)), ("closed", at(16)))),
    # C3: 12:00, still open.
    case(3, at(12)),
    # C4: opened the day before the window: excluded.
    case(4, at(9, day=-1), (("closed", at(10, day=-1)),)),
    # C5: 20:00 -> investigating 21:00 -> closed after the window end: investigating as of end.
    case(5, at(20), (("investigating", at(21)), ("closed", at(1, day=1)))),
    # C6: 13:00 -> closed 14:00 (3600 s), verdict rejected: no confirmed verdict.
    case(
        6,
        at(13),
        (("closed", at(14)),),
        (Determination.FALSE_POSITIVE, ReviewDecision.REJECT, at(13.5)),
    ),
)

VIEW_A = ac.VIEW_A
INPUTS = MetricsInputs(
    tenant_id=A,
    window=WINDOW,
    coverage=VIEW_A,
    eligible_source_ids=frozenset({S1, S2, S3}),
    health=HEALTH,
    findings=FINDINGS,
    cases=CASES,
)


def ratios(area: Any) -> dict[str, Any]:
    return {(m.metric_id, m.window.start.hour): m for m in area.ratios}


def fields(metric: Any) -> tuple[Any, ...]:
    return (metric.numerator, metric.denominator, metric.unknown_reason, metric.percent)


# -- ATT&CK telemetry ---------------------------------------------------------------------------
def test_attack_telemetry_metrics_match_oracle() -> None:
    area = compute_area(Area.ATTACK_TELEMETRY, INPUTS, clearance=FULL)
    found = {m.metric_id: m for m in area.ratios}
    assert fields(found["telemetry_adequate_of_mapped"]) == (18, 37, None, "48.65")
    assert fields(found["assurance_established_of_mapped"]) == (0, 37, None, "0.00")
    for metric_id, metric in found.items():
        if ".tactic." in metric_id:
            tactic = metric_id.rsplit(".", 1)[1]
            rows = [t for t in VIEW_A.techniques if tactic in t.tactics]
            adequate = [t for t in rows if t.telemetry.value == "telemetry_adequate"]
            assert (metric.numerator, metric.denominator) == (len(adequate), len(rows))
    assert set(area.input_digests) == {VIEW_A.digest, VIEW_A.applicability_digest}
    dist = {d.metric_id: d.counts for d in area.distributions}
    assert dist["techniques_by_telemetry_state"] == {
        "not_applicable": 3,
        "telemetry_adequate": 18,
        "telemetry_insufficient": 2,
        "telemetry_partial": 14,
    }


def test_attack_telemetry_unknown_denominators() -> None:
    partial = build_attack_assurance(da.run(A, scope=da.scope(A, complete=False)), da.ATTACK)
    area = compute_area(
        Area.ATTACK_TELEMETRY, INPUTS.model_copy(update={"coverage": partial}), clearance=FULL
    )
    assert {(m.denominator, m.unknown_reason, m.percent) for m in area.ratios} == {
        (None, "inventory_partial", None)
    }
    no_cloud = build_attack_assurance(
        da.run(A, families=("network_traffic", "authentication")), da.ATTACK
    )
    area = compute_area(
        Area.ATTACK_TELEMETRY, INPUTS.model_copy(update={"coverage": no_cloud}), clearance=FULL
    )
    overall = next(m for m in area.ratios if m.metric_id == "telemetry_adequate_of_mapped")
    assert overall.denominator is None and overall.unknown > 0
    assert overall.unknown_reason == "technique_telemetry_unknown"


# -- source health -------------------------------------------------------------------------------
def test_source_health_trend_matches_oracle_with_full_clearance() -> None:
    area = compute_area(Area.SOURCE_HEALTH, INPUTS, clearance=Classification.CONFIDENTIAL)
    found = ratios(area)
    assert fields(found["sources_observed", 12]) == (1, None, "observed_state_unknown", None)
    assert found["sources_observed", 12].unknown == 1
    assert fields(found["sources_adequate", 12]) == (1, None, "adequate_state_unknown", None)
    assert found["sources_adequate", 12].unknown == 2
    assert fields(found["sources_observed", 13]) == (3, 3, None, "100.00")
    # S1's later clean seal replaces its earlier f05 seal in the same window.
    assert fields(found["sources_adequate", 13]) == (2, 3, None, "66.67")
    assert area.withheld_above_clearance == 0
    assert len(found["sources_observed", 13].input_digests) == 3
    assert [m.window.end.minute for m in area.ratios] == [30, 30, 30, 30]


def test_source_health_withholds_records_above_clearance() -> None:
    analyst = clearance_for(frozenset({wa.Role.ANALYST}))
    assert analyst is Classification.INTERNAL
    area = compute_area(Area.SOURCE_HEALTH, INPUTS, clearance=analyst)
    found = ratios(area)
    assert area.withheld_above_clearance == 1
    assert fields(found["sources_observed", 13]) == (2, None, "withheld_above_clearance", None)
    assert found["sources_observed", 13].unknown == 1
    confidential = {h.content_digest for h in HEALTH if h.classification.value == "confidential"}
    assert confidential.isdisjoint(area.input_digests)
    nothing = compute_area(Area.SOURCE_HEALTH, INPUTS, clearance=None)
    assert nothing.withheld_above_clearance == 6
    assert all(m.denominator is None for m in nothing.ratios)


def test_withheld_source_outside_population_does_not_hide_the_denominator() -> None:
    clean = health(S1, "clean", shift_hours=3)
    secret = health(S4, "clean", shift_hours=3, classification=Classification.CONFIDENTIAL)
    inputs = INPUTS.model_copy(
        update={"health": (clean, secret), "eligible_source_ids": frozenset({S1})}
    )
    area = compute_area(Area.SOURCE_HEALTH, inputs, clearance=Classification.INTERNAL)
    found = ratios(area)
    assert fields(found["sources_observed", 15]) == (1, 1, None, "100.00")
    assert fields(found["sources_adequate", 15]) == (1, 1, None, "100.00")
    assert area.withheld_above_clearance == 1
    assert secret.content_digest not in area.input_digests


def test_source_health_population_unknowns() -> None:
    partial = compute_area(
        Area.SOURCE_HEALTH,
        INPUTS.model_copy(update={"eligible_source_ids": None}),
        clearance=FULL,
    )
    assert {m.unknown_reason for m in partial.ratios} == {"inventory_partial"}
    wider = compute_area(
        Area.SOURCE_HEALTH,
        INPUTS.model_copy(update={"eligible_source_ids": frozenset({S1, S2, S3, S4})}),
        clearance=FULL,
    )
    assert ratios(wider)["sources_observed", 13].unknown_reason == "eligible_source_not_assessed"


def test_tampered_health_record_fails_closed() -> None:
    record = HEALTH[0]
    content = dict(record.content) | {"unobserved_reason": "tampered"}
    tampered = record.model_copy(update={"content": content})
    with pytest.raises(HealthRecordInvalid):
        compute_area(
            Area.SOURCE_HEALTH, INPUTS.model_copy(update={"health": (tampered,)}), clearance=FULL
        )


# -- remediation ---------------------------------------------------------------------------------
def test_remediation_metrics_match_oracle() -> None:
    area = compute_area(Area.REMEDIATION, INPUTS, clearance=FULL)
    (owner,) = area.ratios
    assert fields(owner) == (1, 2, None, "50.00")
    dist = {d.metric_id: d.counts for d in area.distributions}
    assert dist["findings_by_status"] == {"accepted_risk": 1, "open": 2, "resolved": 1}
    assert dist["open_findings_by_severity"] == {"high": 1, "low": 1}
    assert dist["open_findings_by_owner_state"] == {"assigned": 1, "unassigned": 1}
    (duration,) = area.durations
    assert (duration.samples, duration.median_seconds, duration.max_seconds) == (1, 7200, 7200)


def test_unknown_owner_makes_denominator_unknown() -> None:
    inputs = INPUTS.model_copy(update={"findings": (*FINDINGS, FindingView(finding=F6, events=()))})
    (owner,) = compute_area(Area.REMEDIATION, inputs, clearance=FULL).ratios
    assert fields(owner) == (1, None, "owner_state_unknown", None) and owner.unknown == 1


def test_finding_digest_ignores_actor_identity() -> None:
    view = FINDINGS[2]
    redacted = FindingView(
        finding=view.finding,
        events=tuple(
            e.model_copy(update={"actor_id": None, "membership_id": None, "redacted": True})
            for e in view.events
        ),
    )
    plain = compute_area(Area.REMEDIATION, INPUTS, clearance=FULL)
    other = compute_area(
        Area.REMEDIATION,
        INPUTS.model_copy(update={"findings": (*FINDINGS[:2], redacted, *FINDINGS[3:])}),
        clearance=FULL,
    )
    assert plain == other


# -- cases ---------------------------------------------------------------------------------------
def test_case_metrics_match_oracle() -> None:
    area = compute_area(Area.CASES, INPUTS, clearance=FULL)
    found = {m.metric_id: m for m in area.ratios}
    assert fields(found["cases_closed_of_opened"]) == (3, 5, None, "60.00")
    assert fields(found["closed_cases_with_confirmed_verdict"]) == (1, 3, None, "33.33")
    (duration,) = area.durations
    assert (duration.samples, duration.median_seconds, duration.max_seconds) == (3, 7200, 21600)
    dist = {d.metric_id: d.counts for d in area.distributions}
    assert dist["cases_by_status"] == {"closed": 3, "investigating": 1, "open": 1}
    assert dist["closure_outcomes"] == {"no_confirmed_verdict": 2, "true_positive": 1}


# -- whole summary -------------------------------------------------------------------------------
def test_empty_inputs_show_no_recorded_evidence() -> None:
    summary = summarize(MetricsInputs(tenant_id=A, window=WINDOW), clearance=FULL)
    assert [(a.area.value, a.state, a.state_reason) for a in summary.areas] == [
        ("attack_telemetry", AreaState.NO_RECORDED_EVIDENCE, "no_sealed_attack_view"),
        ("source_health", AreaState.NO_RECORDED_EVIDENCE, "no_health_assessment_in_window"),
        ("remediation", AreaState.NO_RECORDED_EVIDENCE, "no_recorded_findings"),
        ("cases", AreaState.NO_RECORDED_EVIDENCE, "no_case_opened_in_window"),
    ]


def test_summary_is_reproducible_and_order_independent() -> None:
    first = summarize(INPUTS, clearance=FULL)
    again = summarize(INPUTS, clearance=FULL)
    reordered = summarize(
        INPUTS.model_copy(
            update={
                "health": tuple(reversed(HEALTH)),
                "findings": tuple(reversed(FINDINGS)),
                "cases": tuple(reversed(CASES)),
            }
        ),
        clearance=FULL,
    )
    assert first == again == reordered
    assert first.digest == summary_digest(first) and len(first.digest) == 64
    changed = summarize(INPUTS.model_copy(update={"cases": CASES[:-1]}), clearance=FULL)
    assert changed.digest != first.digest


def test_metric_values_cannot_hide_unknowns() -> None:
    metric = summarize(INPUTS, clearance=FULL).areas[0].ratios[0]
    with pytest.raises(ValidationError):
        type(metric).model_validate(metric.model_dump() | {"denominator": None})
    with pytest.raises(ValidationError):
        type(metric).model_validate(
            metric.model_dump() | {"denominator": None, "unknown_reason": "x", "percent": "1.00"}
        )


def test_cross_tenant_inputs_are_rejected() -> None:
    foreign = case(9, at(9), tenant=B)
    with pytest.raises(ValidationError, match="input_cross_tenant"):
        INPUTS.model_copy(update={"cases": (*CASES, foreign)}).model_validate(
            INPUTS.model_dump() | {"cases": [*CASES, foreign]}
        )
    with pytest.raises(ValidationError, match="input_cross_tenant"):
        MetricsInputs(tenant_id=B, window=WINDOW, health=HEALTH[:1])


@pytest.mark.parametrize("group", ["timeline", "verdicts", "reviews"])
def test_foreign_nested_case_record_is_rejected(group: str) -> None:
    state = CASES[0]
    records = getattr(state, group)
    foreign = records[-1].model_copy(update={"tenant_id": B})
    mixed = state.model_copy(update={group: (*records[:-1], foreign)})
    with pytest.raises(ValidationError, match="input_cross_tenant"):
        MetricsInputs(tenant_id=A, window=WINDOW, cases=(mixed, *CASES[1:]))


def test_outputs_never_use_conclusion_wording() -> None:
    text = json.dumps(summarize(INPUTS, clearance=FULL).model_dump(mode="json"))
    assert FORBIDDEN.search(text) is None


def test_window_must_be_utc_and_bounded() -> None:
    with pytest.raises(ValidationError):
        MetricWindow(start=DAY, end=DAY)
    with pytest.raises(ValidationError):
        MetricWindow(start=DAY, end=DAY + timedelta(days=400))


# -- API ------------------------------------------------------------------------------------------
class Store:
    def __init__(self, *inputs: MetricsInputs, leak: MetricsInputs | None = None) -> None:
        self.inputs = {i.tenant_id: i for i in inputs}
        self.leak = leak

    def inputs_for(self, tenant_id: UUID) -> MetricsInputs | None:
        return self.leak or self.inputs.get(tenant_id)


class Health:
    def latest(self, tenant_id: UUID) -> dict[UUID, Any]:
        return {}


STORE = Store(INPUTS)
AREAS = {
    "attack-telemetry": ("assessment", Operation.READ, "/api/v1/coverage"),
    "source-health": ("evidence", Operation.LIST, "/api/v1/health/sources"),
    "remediation": ("finding", Operation.LIST, None),
    "cases": ("case", Operation.READ, None),  # /api/v1/cases needs the database service
}
# Hand-authored expected policy outcome per principal and area (True = allowed).
EXPECTED = {
    "a.admin": {
        "attack-telemetry": True,
        "source-health": True,
        "remediation": True,
        "cases": True,
    },
    "a.analyst": {
        "attack-telemetry": True,
        "source-health": True,
        "remediation": True,
        "cases": True,
    },
    "a.reviewer": {
        "attack-telemetry": False,
        "source-health": True,
        "remediation": True,
        "cases": True,
    },
    "a.worker": {
        "attack-telemetry": True,
        "source-health": False,
        "remediation": False,
        "cases": True,
    },
    "a.catalog": dict.fromkeys(AREAS, False),
    "a.approver": dict.fromkeys(AREAS, False),
}


def client(store: Any) -> tuple[Any, Any]:
    return wa.make(replace(wa.KNOWLEDGE, metrics=store, coverage=ac.STORE, health=Health()))


@pytest.mark.parametrize("key", sorted(EXPECTED))
def test_area_authorization_is_identical_to_underlying_reads(key: str) -> None:
    api, _ = client(STORE)
    provider = wa.provider()
    principal = provider.authenticate(
        credential=wa.token(key),
        required_purpose="synthetic telemetry assessment",
        request_id="00000000-0000-4000-8000-000000000042",
        now=wa.NOW,
    )
    for area, (resource_type, operation, underlying) in AREAS.items():
        response = api.get(f"/api/v1/metrics/{area}", headers=wa.headers(key))
        policy = evaluate(
            PolicyRequest(
                principal=principal,
                resource=TenantResource(
                    tenant_id=principal.tenant_id,
                    resource_id=principal.tenant_id,
                    resource_type=resource_type,
                ),
                operation=operation,
            ),
            constraints_for(principal),
            decision_id="parity-check",
        )
        assert policy.allowed is EXPECTED[key][area], (key, area)
        assert (response.status_code == 200) is policy.allowed, (key, area)
        if not policy.allowed:
            assert wa.code(response) == "authorization_denied"
        if underlying is not None:
            base = api.get(underlying, headers=wa.headers(key))
            assert (base.status_code == 403) is (response.status_code == 403), (key, area)
    summary = api.get("/api/v1/metrics/summary", headers=wa.headers(key))
    assert (summary.status_code == 200) is all(EXPECTED[key].values())


def test_summary_audits_each_underlying_read() -> None:
    api, appender = client(STORE)
    response = api.get("/api/v1/metrics/summary", headers=wa.headers("a.admin"))
    assert response.status_code == 200
    body = response.json()
    assert body["tenant_id"] == wa.TENANT_A and len(body["digest"]) == 64
    assert body == json.loads(
        summarize(INPUTS, clearance=Classification.CONFIDENTIAL).model_dump_json()
    )
    assert [(r.resource_type, r.operation, r.phase, r.result) for r in appender.records] == [
        (rt, op.value, phase, result)
        for rt, op, _ in AREAS.values()
        for phase, result in (("decision", "allowed"), ("outcome", "succeeded"))
    ]


def test_summary_stops_at_first_denied_area() -> None:
    api, appender = client(STORE)
    response = api.get("/api/v1/metrics/summary", headers=wa.headers("a.worker"))
    assert (response.status_code, wa.code(response)) == (403, "authorization_denied")
    assert [(r.resource_type, r.phase, r.result) for r in appender.records] == [
        ("assessment", "decision", "allowed"),
        ("assessment", "outcome", "succeeded"),
        ("evidence", "decision", "denied"),
    ]


def test_api_applies_callers_evidence_clearance() -> None:
    api, _ = client(STORE)
    analyst = api.get("/api/v1/metrics/source-health", headers=wa.headers("a.analyst")).json()
    admin = api.get("/api/v1/metrics/source-health", headers=wa.headers("a.admin")).json()
    assert (analyst["withheld_above_clearance"], admin["withheld_above_clearance"]) == (1, 0)


@pytest.mark.parametrize("path", ["/api/v1/metrics/summary", "/api/v1/metrics/cases"])
def test_cross_tenant_is_uniform_not_found(path: str) -> None:
    api, _ = client(STORE)
    other = api.get(path, headers=wa.headers("b.analyst"))
    empty, _ = client(Store())
    absent = empty.get(path, headers=wa.headers("b.analyst"))
    leaky, _ = client(Store(leak=INPUTS))
    leaked = leaky.get(path, headers=wa.headers("b.analyst"))
    assert other.status_code == absent.status_code == leaked.status_code == 404
    assert wa.without_request_id(other) == wa.without_request_id(absent)
    assert wa.without_request_id(leaked) == wa.without_request_id(absent)
    assert wa.TENANT_A not in other.text + leaked.text


def test_unconfigured_fails_closed_and_anonymous_is_401() -> None:
    api, appender = client(None)
    response = api.get("/api/v1/metrics/remediation", headers=wa.headers("a.analyst"))
    assert (response.status_code, wa.code(response)) == (503, "service_unavailable")
    anonymous = api.get("/api/v1/metrics/summary")
    assert (anonymous.status_code, wa.code(anonymous)) == (401, "identity_missing")
    assert appender.records == []


def test_invalid_health_record_is_an_audited_failure() -> None:
    record = HEALTH[0]
    tampered = record.model_copy(
        update={"content": dict(record.content) | {"unobserved_reason": "tampered"}}
    )
    api, appender = client(Store(INPUTS.model_copy(update={"health": (tampered,)})))
    response = api.get("/api/v1/metrics/source-health", headers=wa.headers("a.admin"))
    assert (response.status_code, wa.code(response)) == (503, "operation_failed")
    assert [(r.phase, r.result) for r in appender.records] == [
        ("decision", "allowed"),
        ("outcome", "failed"),
    ]
