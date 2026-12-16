"""ENG-015 unit tests: finding generation, wording, owners, severity, redaction, replay.

Trace: V10, V11, S04 (status audit), S05/S12 (redaction by classification), S07 (provenance).
Synthetic only; no database.
"""

from __future__ import annotations

import json
from contextlib import nullcontext
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from findings_support import (
    MAPPING,
    MAPPING_STATUS,
    OWNER,
    SRC1,
    SRC2,
    WINDOW,
    assess,
    f05_records,
    scope,
    src,
)
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness
from health_support import MAPPING_ID, clean_records
from pydantic import ValidationError

from cdos.audit.service import AuditPhase, AuditRecord, AuditService
from cdos.catalog import ReviewStatus
from cdos.connectors.results import QueryState
from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import (
    Classification,
    EvidenceKind,
    SealedEvidence,
    canonical_json,
    sha256_hex,
)
from cdos.evidence.redaction import MASK_VALUE, redact
from cdos.evidence.service import EvidenceService
from cdos.findings.generator import FindingInputError, FindingScope, generate_findings
from cdos.findings.models import (
    FORBIDDEN_WORDING,
    SEVERITY_RULE,
    Finding,
    FindingKind,
    FindingStatus,
    FindingView,
    StatusChange,
    StatusEvent,
    StatusReason,
    finding_id_for,
)
from cdos.findings.report import (
    REPORT_LIMITATIONS,
    ReportError,
    build_canonical,
    render_markdown,
    report_content,
    select_views,
)
from cdos.findings.service import FindingAuditUnavailable, FindingDenied, FindingService
from cdos.health import HealthAssessment, HealthWindow, assessment_draft
from cdos.health.models import AxisState
from cdos.inventory.models import SourceRecord

JOB = UUID("00000000-0000-4000-8000-0000000015b1")
TA = TENANT_A.tenant_id


class Appender:
    def __init__(self, fail: bool = False) -> None:
        self.records: list[AuditRecord] = []
        self.fail = fail

    def append(self, record: AuditRecord) -> None:
        if self.fail:
            raise RuntimeError("synthetic audit outage")
        self.records.append(record)


class Store:
    def __init__(self) -> None:
        self.rows: dict[tuple[UUID, UUID], SealedEvidence] = {}

    def add(self, record: SealedEvidence) -> SealedEvidence:
        self.rows[(record.tenant_id, record.evidence_id)] = record
        return record

    def get(self, tenant_id: UUID, evidence_ids: Any) -> tuple[SealedEvidence, ...]:
        return tuple(self.rows[(tenant_id, i)] for i in evidence_ids if (tenant_id, i) in self.rows)


class MemRepo:
    def __init__(self) -> None:
        self.findings: dict[tuple[UUID, UUID], Finding] = {}
        self.events: dict[tuple[UUID, UUID], list[StatusEvent]] = {}

    def transaction(self, tenant_id: UUID) -> Any:
        return nullcontext(tenant_id)

    def insert_findings(self, context: Any, findings: Any, actor_id: UUID, at: datetime) -> None:
        for f in findings:
            self.findings.setdefault((f.tenant_id, f.finding_id), f)

    def append_event(self, context: Any, event: StatusEvent) -> None:
        events = self.events.setdefault((event.tenant_id, event.finding_id), [])
        if len(events) + 1 != event.sequence:
            raise RuntimeError("sequence conflict")
        events.append(event)

    def load(self, tenant_id: UUID, finding_ids: Any) -> tuple[FindingView, ...]:
        return tuple(
            FindingView(finding=f, events=tuple(self.events.get(key, ())))
            for key, f in sorted(self.findings.items(), key=lambda item: str(item[0]))
            if key[0] == tenant_id and (finding_ids is None or key[1] in finding_ids)
        )


@pytest.fixture
def env(identity_harness: IdentityHarness, reference_clock: FixedClock) -> Any:
    class Env:
        appender = Appender()
        store = Store()
        repo = MemRepo()
        ids = identity_harness

        def evidence(self) -> EvidenceService:
            return EvidenceService(
                None,
                audit=AuditService(self.appender, clock=reference_clock),
                validator=identity_harness.provider,
                clock=reference_clock,
                store=self.store,
            )

        def seal(self, assessment: HealthAssessment, key: str = "a.admin") -> SealedEvidence:
            principal = identity_harness.authenticate(key)
            draft = assessment_draft(assessment, job_id=JOB)
            record = self.evidence()._build(
                principal, UUID(principal.tenant_id), uuid4(), 1, draft, None
            )
            return self.store.add(record)

        def service(self, appender: Appender | None = None) -> FindingService:
            audit = AuditService(appender or self.appender, clock=reference_clock)
            return FindingService(
                None,
                audit=audit,
                validator=identity_harness.provider,
                clock=reference_clock,
                evidence=self.evidence(),
                evidence_store=self.store,
                repository=self.repo,
            )

        def principal(self, key: str) -> PrincipalContext:
            return identity_harness.authenticate(key)

    return Env()


def kinds(findings: tuple[Finding, ...]) -> set[FindingKind]:
    return {f.kind for f in findings}


def generate(
    records: list[SealedEvidence],
    inventory: list[SourceRecord] | None,
    status: dict[tuple[str, int], ReviewStatus] | None = None,
    the_scope: FindingScope | None = None,
) -> tuple[Finding, ...]:
    return generate_findings(
        scope=the_scope or scope(TA),
        assessments=records,
        inventory=inventory,
        mapping_status=MAPPING_STATUS if status is None else status,
    )


def test_verified_zero_unassigned_owner_and_coverage_gap(env: Any) -> None:
    record = src(TA)
    found = generate([env.seal(assess(record, QueryState.COMPLETE))], [record])
    assert FindingKind.SOURCE_NOT_OBSERVED_VERIFIED_ZERO in kinds(found)
    assert FindingKind.SOURCE_OBSERVATION_UNKNOWN not in kinds(found)
    assert FindingKind.OWNERSHIP_UNASSIGNED in kinds(found)
    gap = next(f for f in found if f.kind is FindingKind.COVERAGE_GAP)
    assert gap.source_id is None and gap.facts["eligible"] == 1 and gap.facts["observed"] == 0
    for f in found:
        assert f.provenance.assessment_digests and f.provenance.evidence_ids


@pytest.mark.parametrize("state", [QueryState.DENIED, QueryState.FAILED, QueryState.UNAVAILABLE])
def test_unverifiable_observation_is_unknown_not_absence(env: Any, state: QueryState) -> None:
    record = src(TA, assigned=True)
    found = generate([env.seal(assess(record, state))], [record])
    assert FindingKind.SOURCE_OBSERVATION_UNKNOWN in kinds(found)
    assert FindingKind.SOURCE_NOT_OBSERVED_VERIFIED_ZERO not in kinds(found)
    unknown = next(f for f in found if f.kind is FindingKind.SOURCE_OBSERVATION_UNKNOWN)
    assert unknown.facts["observed_reason"] != "complete_zero_in_scope"


def test_time_quality_defects_from_f05_fixture(env: Any) -> None:
    record = src(TA, assigned=True)
    found = generate([env.seal(assess(record, QueryState.COMPLETE, f05_records()))], [record])
    defect = next(f for f in found if f.kind is FindingKind.TIME_QUALITY_DEFECT)
    assert (
        sum(
            v
            for k, v in defect.facts.items()
            if isinstance(v, int) and k != "late_threshold_seconds"
        )
        > 0
    )


def test_clean_source_has_no_gap_findings_and_known_coverage(env: Any) -> None:
    record = src(TA, assigned=True)
    found = generate([env.seal(assess(record, QueryState.COMPLETE, clean_records(5)))], [record])
    assert not kinds(found) & {
        FindingKind.SOURCE_NOT_OBSERVED_VERIFIED_ZERO,
        FindingKind.SOURCE_OBSERVATION_UNKNOWN,
        FindingKind.FIELD_REQUIRED_MISSING,
        FindingKind.STALE_AGAINST_CADENCE,
        FindingKind.COVERAGE_GAP,
        FindingKind.OWNERSHIP_UNASSIGNED,
        FindingKind.MAPPING_CANDIDATE_UNREVIEWED,
    }


def test_required_field_and_stale_rules(env: Any) -> None:
    record = src(TA, assigned=True)
    base = assess(record, QueryState.COMPLETE, clean_records(5))
    assert base.observed is not None
    required = next(f for f in base.observed.fields if f.conditionality == "required")
    optional = [f for f in base.observed.fields if f.conditionality != "required"]
    broken = required.model_copy(update={"missing": 2, "defect": True})
    quality = base.observed.time_quality.model_copy(
        update={"stale": AxisState.YES, "stale_reason": "last_seen_beyond_cadence"}
    )
    crafted = base.model_copy(
        update={
            "observed": base.observed.model_copy(
                update={"fields": (broken, *optional), "time_quality": quality}
            )
        }
    )
    found = generate([env.seal(crafted)], [record])
    field = next(f for f in found if f.kind is FindingKind.FIELD_REQUIRED_MISSING)
    assert field.facts["path"] == required.path and field.facts["missing"] == 2
    stale = next(f for f in found if f.kind is FindingKind.STALE_AGAINST_CADENCE)
    assert stale.facts["stale_reason"] == "last_seen_beyond_cadence"


def test_owner_assigned_unassigned_and_unknown(env: Any) -> None:
    assigned = src(TA, assigned=True)
    found = generate([env.seal(assess(assigned, QueryState.COMPLETE))], [assigned])
    assert FindingKind.OWNERSHIP_UNASSIGNED not in kinds(found)
    per_source = [f for f in found if f.source_id is not None]
    assert per_source and all(
        f.owner_status == "assigned" and f.owner_id == OWNER for f in per_source
    )
    unknown = generate([env.seal(assess(assigned, QueryState.COMPLETE))], None)
    assert all(f.owner_status == "unknown" and f.owner_id is None for f in unknown)
    gap = next(f for f in unknown if f.kind is FindingKind.COVERAGE_GAP)
    assert gap.facts["eligible"] is None and gap.facts["population_reason"] == "inventory_absent"


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ({}, "unknown"),
        ({(MAPPING_ID, MAPPING.revision): ReviewStatus.CANDIDATE}, "candidate"),
        (None, None),
    ],
)
def test_mapping_review_rule(env: Any, status: Any, expected: str | None) -> None:
    record = src(TA, assigned=True)
    found = generate(
        [env.seal(assess(record, QueryState.COMPLETE, clean_records(3)))], [record], status
    )
    mapping = [f for f in found if f.kind is FindingKind.MAPPING_CANDIDATE_UNREVIEWED]
    if expected is None:
        assert not mapping
    else:
        assert mapping[0].facts["mapping_status"] == expected


def test_severity_rule_ids_and_forbidden_wording(env: Any) -> None:
    record = src(TA)
    found = generate([env.seal(assess(record, QueryState.COMPLETE, f05_records()))], [record], {})
    assert len(kinds(found)) >= 4
    for f in found:
        assert f.severity is SEVERITY_RULE[f.kind]
        assert f.finding_id == finding_id_for(f)
        for text in (f.rationale, *f.limitations):
            assert FORBIDDEN_WORDING.search(text) is None
    values = found[0].model_dump()
    other = "low" if values["severity"].value != "low" else "high"
    with pytest.raises(ValidationError):
        Finding.model_validate(values | {"severity": other})
    with pytest.raises(ValidationError):
        Finding.model_validate(values | {"finding_id": uuid4()})
    for claim in ("The source is secure.", "Tenant is compliant.", "No threats detected."):
        with pytest.raises(ValidationError):
            Finding.model_validate(values | {"rationale": claim})
    assert all(FORBIDDEN_WORDING.search(item) is None for item in REPORT_LIMITATIONS)


def test_generator_rejects_untrusted_or_mismatched_inputs(env: Any) -> None:
    record = src(TA)
    sealed = env.seal(assess(record, QueryState.COMPLETE))
    with pytest.raises(FindingInputError):
        generate([], [record])
    with pytest.raises(FindingInputError):
        generate([sealed, env.seal(assess(record, QueryState.COMPLETE))], [record])
    tampered = sealed.model_copy(update={"content": sealed.content | {"unobserved_reason": "x"}})
    with pytest.raises(FindingInputError):
        generate([tampered], [record])
    with pytest.raises(FindingInputError):
        generate([sealed.model_copy(update={"kind": EvidenceKind.REPORT})], [record])
    other = env.seal(assess(src(TENANT_B.tenant_id), QueryState.COMPLETE), key="b.admin")
    with pytest.raises(FindingInputError):
        generate([other], [record])
    with pytest.raises(FindingInputError):
        generate([sealed], [src(TENANT_B.tenant_id)])
    shifted = HealthWindow(
        start=WINDOW.start, end=WINDOW.end, reference_time=WINDOW.end.replace(hour=13)
    )
    with pytest.raises(FindingInputError):
        generate([sealed], [record], the_scope=FindingScope(tenant_id=TA, window=shifted))


def _report(
    env: Any, classification: Classification, events: bool = True
) -> tuple[dict[str, Any], str, Any, tuple[Finding, ...]]:
    first, second = src(TA, SRC1, assigned=True), src(TA, SRC2)
    records = [
        env.seal(assess(first, QueryState.COMPLETE, f05_records())),
        env.seal(assess(second, QueryState.DENIED)),
    ]
    found = generate(records, [first, second])
    views = []
    for i, f in enumerate(found):
        evs: tuple[StatusEvent, ...] = ()
        if events and i == 0:
            evs = (
                StatusEvent(
                    tenant_id=TA,
                    finding_id=f.finding_id,
                    sequence=1,
                    from_status=FindingStatus.OPEN,
                    to_status=FindingStatus.ACCEPTED_RISK,
                    reason=StatusReason.RISK_ACCEPTED_BY_OWNER,
                    note="accepted by synthetic owner",
                    evidence_id=None,
                    actor_id=OWNER,
                    membership_id=OWNER,
                    recorded_at=WINDOW.end,
                ),
            )
        views.append(FindingView(finding=f, events=evs))
    body, index = build_canonical(
        scope=scope(TA),
        views=views,
        assessments=records,
        inventory=[first, second],
        inventory_truncated=False,
        owner_labels={OWNER: "team-network-a"},
    )
    content, digest, ruleset = report_content(body, index, classification)
    return content, digest, ruleset, found


def test_report_canonical_digest_replays_identically(env: Any) -> None:
    one, digest_one, _, found_one = _report(env, Classification.CONFIDENTIAL)
    two, digest_two, _, found_two = _report(env, Classification.CONFIDENTIAL)
    assert [f.finding_id for f in found_one] == [f.finding_id for f in found_two]
    assert digest_one == digest_two == sha256_hex(two["canonical"])
    assert canonical_json(one["canonical"]) == canonical_json(two["canonical"])
    assert one["evidence_index"] != two["evidence_index"]  # generated IDs differ...
    for item in two["evidence_index"]:  # ...and stay out of the canonical body
        assert item["evidence_id"] not in canonical_json(two["canonical"]).decode()
    coverage = two["canonical"]["coverage"]
    assert coverage["eligible"] == 2 and coverage["observed"]["denominator"] == 2
    markdown = render_markdown(one)
    replayed = render_markdown(two)
    assert markdown.split("## Evidence")[0] == replayed.split("## Evidence")[0]
    assert FORBIDDEN_WORDING.search(markdown) is None


def test_redaction_follows_requested_classification(env: Any) -> None:
    full, full_digest, none_rules, _ = _report(env, Classification.CONFIDENTIAL)
    assert none_rules is None
    assert "team-network-a" in json.dumps(full) and "accepted by synthetic owner" in json.dumps(
        full
    )
    content, digest, rules, _ = _report(env, Classification.INTERNAL)
    assert rules is not None
    redacted, entries = redact(content, rules, tenant_id=TA, salts=None)
    text = json.dumps(redacted)
    assert "team-network-a" not in text and "accepted by synthetic owner" not in text
    assert str(OWNER) not in json.dumps(redacted["canonical"]["findings"])
    assert MASK_VALUE in text and entries
    assert sha256_hex(redacted["canonical"]) == digest != full_digest
    assert {f["owner_status"] for f in redacted["canonical"]["findings"]} >= {"unassigned"}
    for level in (Classification.PUBLIC, Classification.RESTRICTED):
        with pytest.raises(ReportError):
            _report(env, level)


def test_status_changes_are_audited_human_and_evidence_bound(env: Any) -> None:
    record = src(TA)
    sealed = env.seal(assess(record, QueryState.COMPLETE))
    service = env.service()
    found = service.record(env.principal("a.admin"), generate([sealed], [record]))
    target, other = found[0], found[1]
    admin = env.principal("a.admin")
    env.appender.records.clear()
    event = service.change_status(
        admin,
        StatusChange(
            finding_id=target.finding_id,
            to_status=FindingStatus.ACCEPTED_RISK,
            reason=StatusReason.RISK_ACCEPTED_BY_OWNER,
            note="synthetic acceptance",
            expected_sequence=0,
        ),
    )
    assert event.sequence == 1 and event.actor_id == UUID(admin.actor_id)
    phases = [(r.phase, r.result.value, r.resource_type) for r in env.appender.records]
    assert phases == [
        (AuditPhase.DECISION, "allowed", "finding"),
        (AuditPhase.OUTCOME, "succeeded", "finding"),
    ]

    def denied(key: str, change: StatusChange) -> str:
        env.appender.records.clear()
        with pytest.raises(FindingDenied):
            service.change_status(env.principal(key), change)
        return env.appender.records[-1].reason

    reopen_wrong = StatusChange(
        finding_id=target.finding_id,
        to_status=FindingStatus.OPEN,
        reason=StatusReason.REOPENED_FOR_REVIEW,
        expected_sequence=0,
    )
    assert denied("a.admin", reopen_wrong) == "sequence_conflict"
    resolve = StatusChange(
        finding_id=other.finding_id,
        to_status=FindingStatus.RESOLVED,
        reason=StatusReason.REMEDIATION_VERIFIED,
        expected_sequence=0,
    )
    assert denied("a.admin", resolve) == "evidence_required"
    assert (
        denied("a.admin", resolve.model_copy(update={"evidence_id": uuid4()}))
        == "evidence_required"
    )
    assert denied("a.analyst", resolve) == "operation_not_allowed"
    assert denied("b.admin", resolve.model_copy(update={"evidence_id": sealed.evidence_id})) == (
        "finding_not_found"
    )
    assert denied("b.worker", resolve) in {"operation_not_allowed", "resource_type_not_allowed"}
    accept_again = StatusChange(
        finding_id=target.finding_id,
        to_status=FindingStatus.NOT_APPLICABLE,
        reason=StatusReason.SOURCE_RETIRED,
        expected_sequence=1,
    )
    assert denied("a.admin", accept_again) == "invalid_transition"
    done = service.change_status(
        admin, resolve.model_copy(update={"evidence_id": sealed.evidence_id})
    )
    assert done.to_status is FindingStatus.RESOLVED
    with pytest.raises(ValidationError):
        StatusChange(
            finding_id=target.finding_id,
            to_status=FindingStatus.RESOLVED,
            reason=StatusReason.SOURCE_RETIRED,
            expected_sequence=0,
        )
    with pytest.raises(FindingAuditUnavailable):
        env.service(Appender(fail=True)).change_status(
            admin, reopen_wrong.model_copy(update={"expected_sequence": 1})
        )
    assert len(env.repo.events[(TA, target.finding_id)]) == 1


def test_record_requires_cited_sealed_evidence(env: Any) -> None:
    record = src(TA)
    sealed = env.seal(assess(record, QueryState.COMPLETE))
    found = generate([sealed], [record])
    del env.store.rows[(TA, sealed.evidence_id)]
    with pytest.raises(FindingDenied):
        env.service().record(env.principal("a.admin"), found)
    assert env.appender.records[-1].reason == "evidence_mismatch"
    with pytest.raises(FindingDenied):
        env.service().record(env.principal("b.admin"), found)
    assert not env.repo.findings


def test_finding_reads_redact_status_people_below_confidential(env: Any) -> None:
    record = src(TA)
    sealed = env.seal(assess(record, QueryState.COMPLETE))
    service = env.service()
    admin = env.principal("a.admin")
    target = service.record(admin, generate([sealed], [record]))[0]
    service.change_status(
        admin,
        StatusChange(
            finding_id=target.finding_id,
            to_status=FindingStatus.ACCEPTED_RISK,
            reason=StatusReason.RISK_ACCEPTED_BY_OWNER,
            note="synthetic acceptance note",
            expected_sequence=0,
        ),
    )
    service.change_status(
        admin,
        StatusChange(
            finding_id=target.finding_id,
            to_status=FindingStatus.OPEN,
            reason=StatusReason.REOPENED_FOR_REVIEW,
            note="synthetic reopen note",
            expected_sequence=1,
        ),
    )

    def events(key: str) -> tuple[StatusEvent, ...]:
        views = service.list_findings(env.principal(key), TA)
        return next(v for v in views if v.finding.finding_id == target.finding_id).events

    hidden = events("a.analyst")
    assert len(hidden) == 2  # historical events too
    for event in hidden:
        assert event.redacted and event.actor_id is None and event.membership_id is None
        assert event.note is None and event.reason and event.to_status
    assert "synthetic" not in json.dumps([e.model_dump(mode="json") for e in hidden])
    for key in ("a.admin", "a.reviewer"):
        shown = events(key)
        assert [e.note for e in shown] == ["synthetic acceptance note", "synthetic reopen note"]
        assert all(e.actor_id == UUID(admin.actor_id) and not e.redacted for e in shown)
    with pytest.raises(ValidationError):
        StatusEvent.model_validate(hidden[0].model_dump() | {"note": "x"})


def test_report_rejects_assessment_outside_scope_sources(env: Any) -> None:
    first, second = src(TA, SRC1), src(TA, SRC2)
    records = [
        env.seal(assess(first, QueryState.COMPLETE)),
        env.seal(assess(second, QueryState.COMPLETE)),
    ]
    narrow = FindingScope(tenant_id=TA, window=WINDOW, source_ids=(first.source_id,))
    with pytest.raises(ReportError):
        build_canonical(
            scope=narrow,
            views=(),
            assessments=records,
            inventory=[first, second],
            inventory_truncated=False,
            owner_labels={},
        )


def test_narrow_report_excludes_wider_coverage_finding(env: Any) -> None:
    first, second = src(TA, SRC1), src(TA, SRC2)
    a, b = env.seal(assess(first, QueryState.COMPLETE)), env.seal(assess(second, QueryState.DENIED))
    wide = generate([a, b], [first, second])
    gap = next(f for f in wide if f.kind is FindingKind.COVERAGE_GAP)
    assert set(gap.provenance.assessment_digests) == {a.content_digest, b.content_digest}
    assert gap.facts["population_scope"] == "all" and gap.facts["assessment_set"]
    narrow = FindingScope(tenant_id=TA, window=WINDOW, source_ids=(first.source_id,))
    views = [FindingView(finding=f, events=()) for f in wide]
    with pytest.raises(ReportError):  # unselected wide coverage finding is refused
        build_canonical(
            scope=narrow,
            views=views,
            assessments=[a],
            inventory=[first, second],
            inventory_truncated=False,
            owner_labels={},
        )
    chosen = select_views(views, narrow, {a.content_digest})
    assert chosen and all(v.finding.source_id == first.source_id for v in chosen)
    body, _ = build_canonical(
        scope=narrow,
        views=chosen,
        assessments=[a],
        inventory=[first, second],
        inventory_truncated=False,
        owner_labels={},
    )
    assert FindingKind.COVERAGE_GAP.value not in {f["kind"] for f in body["findings"]}
    assert body["coverage"]["eligible"] == 1
    own_scope = generate([a], [first, second], the_scope=narrow)
    own_gap = [f for f in own_scope if f.kind is FindingKind.COVERAGE_GAP]
    assert all(f.finding_id != gap.finding_id for f in own_gap)
    assert select_views(
        [FindingView(finding=f, events=()) for f in own_scope], narrow, {a.content_digest}
    )
