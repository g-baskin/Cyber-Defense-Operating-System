"""ENG-023d read-only health and findings workspace endpoints (unit).

Trace: UI-001/V14 (API portion), V04, V07, V10, V11, S01, S12. Synthetic data only.
"""

from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from findings_support import MAPPING_STATUS, SRC1, SRC2, assess, f05_records, scope, src
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness

from cdos.api.app import create_app
from cdos.api.routes import WorkspaceServices
from cdos.audit.service import AuditRecord, AuditService
from cdos.connectors.results import QueryState
from cdos.evidence.models import SealedEvidence
from cdos.evidence.service import EvidenceService
from cdos.findings.generator import generate_findings
from cdos.findings.models import (
    Finding,
    FindingStatus,
    FindingView,
    StatusChange,
    StatusEvent,
    StatusReason,
)
from cdos.findings.service import FindingService
from cdos.health import HealthAssessment, assessment_draft
from cdos.health.reader import SealedHealth, latest_per_source, parse_sealed_health
from cdos.settings import Settings

JOB = UUID("00000000-0000-4000-8000-0000000023d1")
SRC_B = "00000000-0000-4000-8000-0000000023f3"
SRC3 = "00000000-0000-4000-8000-0000000023f4"
TA, TB = TENANT_A.tenant_id, TENANT_B.tenant_id
PATHS = (
    "/api/v1/findings",
    f"/api/v1/findings/{uuid4()}",
    "/api/v1/health/sources",
    f"/api/v1/health/sources/{SRC1}",
)


class Appender:
    def __init__(self) -> None:
        self.records: list[AuditRecord] = []

    def append(self, record: AuditRecord) -> None:
        self.records.append(record)


class Store:
    def __init__(self) -> None:
        self.rows: dict[tuple[UUID, UUID], SealedEvidence] = {}

    def add(self, record: SealedEvidence) -> SealedEvidence:
        self.rows[(record.tenant_id, record.evidence_id)] = record
        return record

    def get(self, tenant_id: UUID, evidence_ids: Any) -> tuple[SealedEvidence, ...]:
        return tuple(self.rows[(tenant_id, i)] for i in evidence_ids if (tenant_id, i) in self.rows)


class MemHealth:
    """In-memory stand-in for ``PostgresHealthReader`` using the same parsing and selection."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def latest(self, tenant_id: UUID) -> dict[UUID, SealedHealth]:
        rows = [r for (t, _), r in sorted(self.store.rows.items(), key=str) if t == tenant_id]
        return latest_per_source([parse_sealed_health(r, tenant_id) for r in rows])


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
        self.events.setdefault((event.tenant_id, event.finding_id), []).append(event)

    def load(self, tenant_id: UUID, finding_ids: Any) -> tuple[FindingView, ...]:
        return tuple(
            FindingView(finding=f, events=tuple(self.events.get(key, ())))
            for key, f in sorted(self.findings.items(), key=lambda item: str(item[0]))
            if key[0] == tenant_id and (finding_ids is None or key[1] in finding_ids)
        )


class Env:
    def __init__(self, ids: IdentityHarness, clock: FixedClock) -> None:
        self.ids, self.clock = ids, clock
        self.store, self.repo, self.appender = Store(), MemRepo(), Appender()
        self.evidence = EvidenceService(
            None,
            audit=AuditService(Appender(), clock=clock),
            validator=ids.provider,
            clock=clock,
            store=self.store,
        )
        self.findings = FindingService(
            None,
            audit=AuditService(Appender(), clock=clock),
            validator=ids.provider,
            clock=clock,
            evidence=self.evidence,
            evidence_store=self.store,
            repository=self.repo,
        )
        a1, a2, b1 = src(TA, SRC1), src(TA, SRC2), src(TB, SRC_B)
        self.sealed_a = [
            self.seal(assess(a1, QueryState.COMPLETE, f05_records())),
            self.seal(assess(a2, QueryState.COMPLETE)),
        ]
        self.sealed_b = self.seal(assess(b1, QueryState.COMPLETE), "b.admin")
        admin_a, admin_b = ids.authenticate("a.admin"), ids.authenticate("b.admin")
        self.found_a = self.findings.record(
            admin_a,
            generate_findings(
                scope=scope(TA),
                assessments=self.sealed_a,
                inventory=[a1, a2],
                mapping_status=MAPPING_STATUS,
            ),
        )
        self.found_b = self.findings.record(
            admin_b,
            generate_findings(
                scope=scope(TB),
                assessments=[self.sealed_b],
                inventory=[b1],
                mapping_status=MAPPING_STATUS,
            ),
        )
        self.accepted = self.found_a[0]
        self.findings.change_status(
            admin_a,
            StatusChange(
                finding_id=self.accepted.finding_id,
                to_status=FindingStatus.ACCEPTED_RISK,
                reason=StatusReason.RISK_ACCEPTED_BY_OWNER,
                note="synthetic acceptance note",
                expected_sequence=0,
            ),
        )
        self.client = TestClient(
            create_app(
                Settings(),
                identity_provider=ids.provider,
                audit_service=AuditService(self.appender, clock=clock),
                clock=clock,
                workspace=WorkspaceServices(findings=self.findings, health=MemHealth(self.store)),
            )
        )

    def seal(
        self, assessment: HealthAssessment, key: str = "a.admin", classification: str = "internal"
    ) -> SealedEvidence:
        principal = self.ids.authenticate(key)
        draft = assessment_draft(assessment, job_id=JOB).model_copy(
            update={"classification": classification}
        )
        record = self.evidence._build(principal, UUID(principal.tenant_id), uuid4(), 1, draft, None)
        return self.store.add(record)

    def get(self, key: str, path: str) -> Any:
        return self.client.get(
            path, headers={"Authorization": f"Bearer {self.ids.credential(key)}"}
        )


@pytest.fixture
def env(identity_harness: IdentityHarness, reference_clock: FixedClock) -> Env:
    return Env(identity_harness, reference_clock)


def code(response: Any) -> str:
    return str(response.json()["error"]["code"])


def without_request_id(response: Any) -> dict[str, Any]:
    body = dict(response.json()["error"])
    assert body.pop("request_id")
    return body


@pytest.mark.parametrize("path", PATHS)
def test_authentication_required_and_nothing_audited(env: Env, path: str) -> None:
    response = env.client.get(path)
    assert (response.status_code, code(response)) == (401, "identity_missing")
    assert env.appender.records == []


@pytest.mark.parametrize("path", PATHS)
def test_runtime_worker_is_denied(env: Env, path: str) -> None:
    response = env.get("b.worker", path)
    assert (response.status_code, code(response)) == (403, "authorization_denied")


def test_findings_are_tenant_scoped_and_redacted_below_confidential(env: Env) -> None:
    analyst = env.get("a.analyst", "/api/v1/findings?limit=100").json()
    ids = {item["finding_id"] for item in analyst["items"]}
    assert ids == {str(f.finding_id) for f in env.found_a}
    accepted = next(i for i in analyst["items"] if i["finding_id"] == str(env.accepted.finding_id))
    assert accepted["status"] == "accepted_risk"
    (event,) = accepted["events"]
    assert event["redacted"] is True and event.get("note") is None
    assert event.get("actor_id") is None and "synthetic acceptance note" not in str(analyst)
    admin = env.get("a.admin", f"/api/v1/findings/{env.accepted.finding_id}").json()
    assert admin["events"][0]["note"] == "synthetic acceptance note"
    assert "tenant_id" not in admin["events"][0]


def test_cross_tenant_finding_is_uniform_not_found(env: Env) -> None:
    foreign = env.get("a.admin", f"/api/v1/findings/{env.found_b[0].finding_id}")
    absent = env.get("a.admin", f"/api/v1/findings/{uuid4()}")
    assert foreign.status_code == absent.status_code == 404
    assert without_request_id(foreign) == without_request_id(absent)


def test_findings_filters_and_pagination(env: Env) -> None:
    accepted = env.get("a.analyst", "/api/v1/findings?status=accepted_risk").json()
    assert [i["finding_id"] for i in accepted["items"]] == [str(env.accepted.finding_id)]
    kind = env.found_a[0].kind.value
    by_kind = env.get("a.analyst", f"/api/v1/findings?kind={kind}").json()
    assert by_kind["items"] and {i["kind"] for i in by_kind["items"]} == {kind}
    seen: list[str] = []
    url = "/api/v1/findings?limit=1"
    while url:
        page = env.get("a.analyst", url).json()
        assert len(page["items"]) == 1
        seen.append(page["items"][0]["finding_id"])
        url = (
            f"/api/v1/findings?limit=1&cursor={page['next_cursor']}" if page["next_cursor"] else ""
        )
    assert seen == sorted(seen) and len(seen) == len(env.found_a)
    for query, expected in (
        ("kind=bogus", "invalid_filter"),
        ("q=1", "invalid_filter"),
        ("status=open&status=resolved", "invalid_filter"),
        ("limit=101", "invalid_page_size"),
        ("cursor=%21", "invalid_cursor"),
    ):
        response = env.get("a.analyst", f"/api/v1/findings?{query}")
        assert (response.status_code, code(response)) == (422, expected)


def test_health_summary_is_tenant_scoped_and_audited(env: Env) -> None:
    env.appender.records.clear()
    page = env.get("a.analyst", "/api/v1/health/sources").json()
    assert {i["source_id"] for i in page["items"]} == {SRC1, SRC2}
    assert page["withheld_above_clearance"] == 0
    item = next(i for i in page["items"] if i["source_id"] == SRC1)
    assert item["integrity_verified"] is True and item["record_digest"]
    assert {a["name"] for a in item["axes"]} >= {"observed", "adequate", "tested"}
    assert item["owner"] == {"status": "unassigned", "owner_id": None}
    assert item["field_classes"] and item["result_state"] == "complete"
    assert [(r.phase, r.result, r.resource_type, r.operation) for r in env.appender.records] == [
        ("decision", "allowed", "evidence", "list"),
        ("outcome", "succeeded", "evidence", "list"),
    ]
    foreign = env.get("a.analyst", f"/api/v1/health/sources/{SRC_B}")
    absent = env.get("a.analyst", f"/api/v1/health/sources/{uuid4()}")
    assert foreign.status_code == absent.status_code == 404
    assert without_request_id(foreign) == without_request_id(absent)
    own = env.get("a.analyst", f"/api/v1/health/sources/{SRC1}")
    assert own.status_code == 200 and own.json()["evidence_id"] == item["evidence_id"]


def test_health_withholds_above_clearance(env: Env) -> None:
    env.seal(assess(src(TA, SRC3), QueryState.COMPLETE), classification="confidential")
    analyst = env.get("a.analyst", "/api/v1/health/sources").json()
    assert analyst["withheld_above_clearance"] == 1
    assert {i["source_id"] for i in analyst["items"]} == {SRC1, SRC2}
    assert env.get("a.analyst", f"/api/v1/health/sources/{SRC3}").status_code == 404
    admin = env.get("a.admin", f"/api/v1/health/sources/{SRC3}")
    assert admin.status_code == 200 and admin.json()["classification"] == "confidential"


def test_health_filters(env: Env) -> None:
    complete = env.get("a.analyst", "/api/v1/health/sources?result_state=complete").json()
    assert complete["items"] and {i["result_state"] for i in complete["items"]} == {"complete"}
    unassigned = env.get("a.analyst", "/api/v1/health/sources?owner_status=assigned").json()
    assert unassigned["items"] == []
    for query in ("result_state=bogus", "source_id=x", "owner_status=assigned&owner_status=x"):
        response = env.get("a.analyst", f"/api/v1/health/sources?{query}")
        assert (response.status_code, code(response)) == (422, "invalid_filter")


def test_tampered_health_record_fails_closed_and_is_audited(env: Env) -> None:
    record = env.sealed_a[0]
    env.store.add(record.model_copy(update={"content": {**record.content, "event_family": "x"}}))
    env.appender.records.clear()
    response = env.get("a.analyst", "/api/v1/health/sources")
    assert (response.status_code, code(response)) == (503, "operation_failed")
    assert [(r.phase, r.result) for r in env.appender.records] == [
        ("decision", "allowed"),
        ("outcome", "failed"),
    ]


def test_latest_seal_per_source_wins_deterministically(env: Env) -> None:
    first = parse_sealed_health(env.sealed_a[0], TA)
    later = SealedHealth(
        first.evidence.model_copy(update={"sealed_at": first.evidence.sealed_at + timedelta(1)}),
        first.assessment,
    )
    chosen = latest_per_source([later, first])[first.assessment.source_id]
    assert chosen is later
    assert latest_per_source([first, later]) == latest_per_source([later, first])
