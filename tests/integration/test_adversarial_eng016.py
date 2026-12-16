"""ENG-016 adversarial integration suite over the two-tenant vertical slice (synthetic only).

Every test runs against the real services wired by ``scripts/demo_vertical_slice.py`` on the
pinned PostgreSQL schema (forced RLS, separate runtime and audit-append roles). Each test names
the V/S validation IDs it exercises; passing a test is scoped evidence, not acceptance.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.rows import dict_row
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine

from cdos.agents.check import ToolArguments
from cdos.agents.models import seal as seal_agent
from cdos.agents.registry import AgentRegistry
from cdos.agents.synthetic import (
    COVERAGE_REVIEWER,
    SAMPLE_READER,
    synthetic_agent,
    synthetic_capabilities,
    synthetic_skills,
    synthetic_tools,
)
from cdos.api.app import create_app
from cdos.api.routes import packaged_knowledge
from cdos.approvals.models import (
    ApprovalVerdict,
    AutonomyOutcome,
    AutonomyPolicy,
    AutonomyPolicyRegistry,
    arguments_hash,
    p1_default_policy,
)
from cdos.approvals.service import ApprovalDenied, ApprovalDraft, ApprovalService
from cdos.audit.service import AuditPhase, AuditRecord, AuditService
from cdos.connectors.capabilities import QueryOperation
from cdos.domain.identity import Role
from cdos.evidence.models import Classification, EvidenceRef, ExportRequest
from cdos.evidence.service import (
    EvidenceAuditUnavailable,
    EvidenceDenied,
    EvidenceService,
    PostgresEvidenceStore,
)
from cdos.findings.models import FindingStatus, StatusChange, StatusReason
from cdos.findings.persistence import PostgresFindingRepository
from cdos.findings.service import FindingAuditUnavailable, FindingDenied, FindingService
from cdos.health import seal_assessment
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.inventory import InventoryError, SourceDeclaration
from cdos.jobs.models import JobContractError, JobStatus
from cdos.jobs.service import JobAuditUnavailable, JobDenied, JobService
from cdos.persistence.database import tenant_transaction
from cdos.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TABLES = (
    "finding_status_event, finding, evidence_record, job_run, source_owner_history, "
    "source_instance, source_owner, approval_consumption, approval_decision, "
    "approval_request, audit_event"
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def _load_demo() -> Any:
    name = "cdos_eng016_demo_vertical_slice"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts/demo_vertical_slice.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


demo = _load_demo()
TA, TB = demo.TENANTS["A"], demo.TENANTS["B"]


def truncate() -> None:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")


def admin_rows(query: str, *params: Any) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query, params).fetchall())  # type: ignore[arg-type]


def count(table: str) -> int:
    (row,) = admin_rows(f"SELECT count(*) AS n FROM {table}")  # noqa: S608
    return int(row["n"])


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL and AUDIT_URL
    truncate()
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()
    truncate()


@pytest.fixture
def world(engines: tuple[Engine, Engine]) -> Any:
    """Onboarded two-tenant slice with collection jobs processed (no evidence sealed yet)."""
    value = demo.VerticalSlice(*engines)
    value.require_fresh()
    value.onboard()
    value.build_worker()
    value.collect()
    return value


@pytest.fixture
def full(engines: tuple[Engine, Engine]) -> Any:
    return demo.VerticalSlice(*engines).run()


class OutcomeFails:
    """Protected audit append that fails on every success outcome (decision still recorded)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def append(self, record: AuditRecord) -> None:
        if record.phase is AuditPhase.OUTCOME:
            raise RuntimeError("synthetic audit outage")
        self.inner.append(record)


class FailingJobWriter:
    def write(self, connection: Connection, record: AuditRecord) -> None:
        raise RuntimeError("synthetic audit outage")


def outcome(call: Any) -> tuple[str, str]:
    try:
        call()
    except Exception as error:  # noqa: BLE001 - the comparison is the point
        return type(error).__name__, str(getattr(error, "reason", None) or error)
    return "allowed", ""


# --------------------------------------------------------------------------- replay


def test_demo_replays_deterministically_on_a_fresh_schema(
    engines: tuple[Engine, Engine], tmp_path: Path
) -> None:
    """V10, V15 (subset), S07a, S03b/S12a: same frozen inputs give the same summary digest."""
    first = demo.VerticalSlice(*engines).run()
    first_summary = first.summary()
    evidence = demo.write_outputs(first, first_summary, tmp_path / "run1")
    first_ids = first.volatile()
    truncate()
    second = demo.VerticalSlice(*engines).run()
    second_summary = second.summary()
    assert second_summary == first_summary
    assert second_summary["summary_digest"] == first_summary["summary_digest"]
    assert second.volatile()["A"]["report_evidence"] != first_ids["A"]["report_evidence"]
    # Generated credentials never reach any written artifact.
    written = "".join(p.read_text() for p in (tmp_path / "run1").rglob("*") if p.is_file())
    for key in ("a.admin", "a.reviewer", "b.admin", "b.worker"):
        assert first.slice.ids.credential(key) not in written
    assert json.loads(evidence.read_text())["summary_digest"] == first_summary["summary_digest"]
    # A second run into a non-fresh database is refused rather than merged.
    with pytest.raises(demo.DemoError):
        demo.VerticalSlice(*engines).require_fresh()


# --------------------------------------------------------------------------- cross-tenant


def test_cross_tenant_service_reads_and_writes_match_missing(full: Any) -> None:
    """S01b, S02c, V02, V11: another tenant's object is indistinguishable from a missing one."""
    world = full.slice
    a_source = world.sources["A"][0].record.source_id
    a_job = world.sources["A"][0].job.job_id
    a_evidence = world.sources["A"][0].evidence_id
    a_finding = full.outputs["A"]["findings"][0].finding_id
    missing = uuid4()
    b_admin, b_analyst, b_reviewer = (world.p(f"b.{k}") for k in ("admin", "analyst", "reviewer"))

    pairs = [
        (
            lambda i: world.inventory.get(b_admin, i),
            a_source,
        ),
        (
            lambda i: world.inventory.set_eligibility(
                b_admin, i, demo.Eligibility.INELIGIBLE, demo.EligibilityReason.OUT_OF_SCOPE
            ),
            a_source,
        ),
        (lambda i: world.jobs.get(b_analyst, i), a_job),
        (lambda i: world.jobs.cancel(b_admin, i), a_job),
        (
            lambda i: world.evidence.read(b_reviewer, EvidenceRef(tenant_id=TB, evidence_id=i)),
            a_evidence,
        ),
        (
            lambda i: world.findings.change_status(
                b_admin,
                StatusChange(
                    finding_id=i,
                    to_status=FindingStatus.NOT_APPLICABLE,
                    reason=StatusReason.OUT_OF_SCOPE_CONFIRMED,
                    expected_sequence=0,
                ),
            ),
            a_finding,
        ),
    ]
    for call, foreign in pairs:
        observed = outcome(lambda c=call, f=foreign: c(f))
        assert observed[0] != "allowed"
        assert observed == outcome(lambda c=call: c(missing))
    # Naming tenant A explicitly is refused before any lookup.
    with pytest.raises(EvidenceDenied):
        world.evidence.read(b_reviewer, EvidenceRef(tenant_id=TA, evidence_id=a_evidence))
    with pytest.raises(FindingDenied):
        world.findings.list_findings(b_admin, TA)
    # Nothing of tenant A changed and RLS shows tenant B none of it.
    assert world.inventory.get(world.p("a.admin"), a_source).eligibility.value == "eligible"
    assert world.jobs.get(world.p("a.analyst"), a_job).status is JobStatus.SUCCEEDED
    with tenant_transaction(world.runtime, TB) as connection:
        for table in ("source_instance", "job_run", "evidence_record", "finding"):
            ids = connection.scalars(text(f"SELECT tenant_id FROM {table}")).all()  # noqa: S608
            assert set(ids) <= {TB}


def test_cross_tenant_api_reads_are_the_same_404_and_writes_are_not_routed(full: Any) -> None:
    """S01b, S12b, V14 (API portion): uniform 404; the API exposes no write methods."""
    world = full.slice
    app = create_app(
        Settings(),
        identity_provider=world.ids.provider,
        audit_service=world.audit,
        clock=world.clock,
        workspace=replace(
            packaged_knowledge(),
            inventory=world.inventory,
            evidence=world.evidence,
            jobs=world.jobs,
        ),
    )
    client = TestClient(app)

    def call(key: str, method: str, path: str) -> Any:
        token = world.ids.credential(key)
        return client.request(method, path, headers={"Authorization": f"Bearer {token}"})

    targets = {
        "sources": world.sources["A"][0].record.source_id,
        "jobs": world.sources["A"][0].job.job_id,
        "evidence": world.sources["A"][0].evidence_id,
    }
    for collection, foreign in targets.items():
        key = "b.reviewer" if collection == "evidence" else "b.analyst"
        own_key = key.replace("b.", "a.")
        assert call(own_key, "GET", f"/api/v1/{collection}/{foreign}").status_code == 200
        other = call(key, "GET", f"/api/v1/{collection}/{foreign}")
        absent = call(key, "GET", f"/api/v1/{collection}/{uuid4()}")
        assert other.status_code == absent.status_code == 404
        strip = [dict(r.json()["error"], request_id=None) for r in (other, absent)]
        assert strip[0] == strip[1]
        assert str(foreign) not in other.text
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            foreign_write = call("b.analyst", method, f"/api/v1/{collection}/{foreign}")
            missing_write = call("b.analyst", method, f"/api/v1/{collection}/{uuid4()}")
            assert foreign_write.status_code == missing_write.status_code == 405
    assert world.inventory.get(world.p("a.admin"), targets["sources"]) is not None


# --------------------------------------------------------------------------- missing evidence


def test_missing_evidence_fails_closed_without_writes(full: Any) -> None:
    """S07d, S05c, V10: unknown evidence IDs or a missing job cannot produce findings or reports."""
    world = full.slice
    admin = world.p("a.admin")
    findings_before, evidence_before = count("finding"), count("evidence_record")
    real = world.evidence_ids("A")
    for ids in ([uuid4()], [*real, uuid4()]):
        with pytest.raises(FindingDenied):
            world.findings.generate_and_record(
                admin, world.scope("A"), ids, inventory=None, mapping_status={}
            )
        with pytest.raises(FindingDenied):
            world.findings.generate_report(
                admin,
                world.scope("A"),
                ids,
                classification=Classification.CONFIDENTIAL,
                job_id=world.sources["A"][0].job.job_id,
                inventory=None,
            )
    with pytest.raises(EvidenceDenied):  # assessment sealed against a job that does not exist
        seal_assessment(world.evidence, admin, world.sources["A"][0].assessment, job_id=uuid4())
    with pytest.raises(FindingDenied):  # export of an unknown ID is refused, not emptied
        world.findings.export_report(
            world.p("a.reviewer"),
            ExportRequest(
                tenant_id=TA,
                evidence_ids=(uuid4(),),
                classification_ceiling=Classification.CONFIDENTIAL,
            ),
        )
    assert (count("finding"), count("evidence_record")) == (findings_before, evidence_before)


# --------------------------------------------------------------------------- partial / unknown


def test_partial_and_unavailable_telemetry_stay_unknown_not_absent(full: Any) -> None:
    """V04, V07, S07c, S09a: partial or throttled collection never becomes verified absence."""
    summary = full.summary()
    a_edge01, a_edge02 = summary["tenants"]["A"]["sources"]
    assert a_edge01["collection"]["state"] == "partial"
    assert a_edge01["collection"]["matched_count"] is None
    assert a_edge01["collection"]["supports_no_matches"] is False
    assert a_edge02["collection"]["state"] == "unavailable"
    assert a_edge02["health"]["axes"]["observed"] == "unknown"
    assert a_edge02["health"]["axes"]["adequate"] == "unknown"
    kinds = {f["kind"] for tenant in summary["tenants"].values() for f in tenant["findings"]}
    assert "source_observation_unknown" in kinds
    assert "source_not_observed_verified_zero" not in kinds
    report = full.outputs["A"]["report"].evidence.content["canonical"]
    assert report["finding_counts"]["source_not_observed_verified_zero"] == 0
    assert report["finding_counts"]["source_observation_unknown"] == 1
    # Only a complete zero supports "no matches"; tenant B's complete result has matches.
    b_edge = summary["tenants"]["B"]["sources"][0]["collection"]
    assert (b_edge["state"], b_edge["supports_no_matches"]) == ("complete", False)


# --------------------------------------------------------------------------- authority


def test_revoked_submitter_mid_flow_fails_the_job_closed(world: Any) -> None:
    """S01d, S06d, S09b: revocation between submit and execution denies the run; no retry."""
    run = world.sources["A"][0]
    queued = world.jobs.submit(
        world.p("a.analyst"),
        world.submission(str(run.record.source_id), "eng016-revoked-0001"),
    )
    world.ids.provider.revoke_membership(world.ids.memberships["a.analyst"])
    with pytest.raises(JobDenied) as error:
        world.worker.run_once(world.p("a.worker"), worker_id=uuid4())
    assert error.value.reason == "identity_revoked"
    job = world.jobs.get(world.p("a.admin"), queued.job_id)
    assert (job.status, job.error_code.value, job.result_summary) == (
        JobStatus.FAILED,
        "authorization_revoked",
        None,
    )
    with pytest.raises(JobDenied) as retry:
        world.jobs.retry(world.p("a.admin"), queued.job_id)
    assert retry.value.reason == "not_retryable"
    denied = admin_rows(
        "SELECT reason FROM audit_event WHERE tenant_id = %s AND result = 'denied'", TA
    )
    assert {"reason": "identity_revoked"} in denied


def test_revoked_and_expired_sessions_cannot_seal_or_export(world: Any) -> None:
    """S01d, S01e, S04a: revoked admin cannot seal; expired session cannot export."""
    world.normalize()
    world.assess()
    sealed_before = count("evidence_record")
    admin = world.p("a.admin")
    world.ids.provider.revoke_session(world.ids.sessions["a.admin"])
    with pytest.raises(FindingDenied):
        world.findings.generate_report(
            admin,
            world.scope("A"),
            world.evidence_ids("A"),
            classification=Classification.CONFIDENTIAL,
            job_id=world.sources["A"][0].job.job_id,
            inventory=[r.record for r in world.sources["A"]],
        )
    assert count("evidence_record") == sealed_before
    reviewer = world.p("a.reviewer")
    world.clock.instant = world.clock.instant + timedelta(hours=2)  # past session expiry
    with pytest.raises(FindingDenied):
        world.findings.export_report(
            reviewer,
            ExportRequest(
                tenant_id=TA,
                evidence_ids=tuple(world.evidence_ids("A")),
                classification_ceiling=Classification.CONFIDENTIAL,
            ),
        )


# --------------------------------------------------------------------------- jobs


def test_job_failure_retry_cap_and_overbound_request(full: Any) -> None:
    """S09a, S09b, V04: two attempts then retry_limit_reached; overbound budgets are rejected."""
    world = full.slice
    run = world.sources["A"][1]
    assert (run.job.status, run.job.attempt_count, run.retry_denial) == (
        JobStatus.FAILED,
        2,
        "retry_limit_reached",
    )
    (row,) = admin_rows(
        "SELECT status, attempt_count, error_code FROM job_run WHERE job_id = %s", run.job.job_id
    )
    assert row == {"status": "failed", "attempt_count": 2, "error_code": "source_unavailable"}
    denials = admin_rows(
        "SELECT count(*) AS n FROM audit_event WHERE run_id = %s AND reason = %s",
        run.job.job_id,
        "retry_limit_reached",
    )
    assert denials == [{"n": 1}]
    spec = world.submission(str(run.record.source_id), "eng016-overbound").model_dump(mode="json")
    spec["parameters"]["query"]["budget"]["max_rows"] = 5000
    with pytest.raises(JobContractError):
        demo.parse_job_submission(spec)


# --------------------------------------------------------------------------- audit failure


def test_audit_write_failure_rolls_back_each_business_write(world: Any) -> None:
    """S04c: no source, job, evidence or finding persists when its audit outcome cannot."""
    broken = AuditService(OutcomeFails(world.appender), clock=world.clock)
    admin = world.p("a.admin")
    inventory_before = count("source_instance")
    world.inventory._audit = broken  # same service, audit path swapped for the outage
    with pytest.raises(Exception) as failure:  # noqa: B017 - any refusal; rows are asserted
        world.inventory.register(
            admin,
            SourceDeclaration(
                display_name="edge-fw-audit",
                connector_id=demo.FIXTURE_CAPABILITY.connector_id,
                profile_id=demo.PROFILE_ID,
                profile_revision=world.profile.revision,
                environment=demo.ENVIRONMENT,
                source_format="json",
            ),
        )
    assert not isinstance(failure.value, InventoryError)
    assert count("source_instance") == inventory_before
    world.inventory._audit = world.audit

    jobs_before = count("job_run")
    jobs = JobService(
        world.runtime,
        validator=world.ids.provider,
        clock=world.clock,
        catalog_version=demo.CATALOG_VERSION,
        audit_writer=FailingJobWriter(),
    )
    with pytest.raises(JobAuditUnavailable):
        jobs.submit(world.p("a.analyst"), world.submission("x", "eng016-audit-0001"))
    assert count("job_run") == jobs_before

    world.normalize()
    evidence = EvidenceService(
        world.runtime, audit=broken, validator=world.ids.provider, clock=world.clock
    )
    run = world.sources["A"][0]
    world.evidence, healthy = evidence, world.evidence
    evidence_before = count("evidence_record")
    with pytest.raises(EvidenceAuditUnavailable):
        world.assess()
    assert count("evidence_record") == evidence_before
    world.evidence = healthy
    world.assess()
    findings = FindingService(
        world.runtime,
        audit=broken,
        validator=world.ids.provider,
        clock=world.clock,
        evidence=healthy,
        evidence_store=PostgresEvidenceStore(world.runtime),
        repository=PostgresFindingRepository(world.runtime),
    )
    with pytest.raises(FindingAuditUnavailable):
        findings.generate_and_record(
            admin,
            world.scope("A"),
            world.evidence_ids("A"),
            inventory=[r.record for r in world.sources["A"]],
            mapping_status={},
        )
    assert count("finding") == 0
    # A denial stays a denial while audit is down (analyst may not seal).
    with pytest.raises(EvidenceDenied):
        seal_assessment(evidence, world.p("a.analyst"), run.assessment, job_id=run.job.job_id)


# --------------------------------------------------------------------------- tamper


def test_privileged_tamper_of_sealed_evidence_is_detected_on_read_and_export(full: Any) -> None:
    """S07d, S04b, S05c: content altered out of band fails integrity; runtime cannot alter."""
    world = full.slice
    report_id = full.outputs["A"]["report"].evidence.evidence_id
    with pytest.raises(Exception):  # noqa: B017 - runtime role has no UPDATE path
        with tenant_transaction(world.runtime, TA) as connection:
            connection.execute(
                text("UPDATE evidence_record SET classification = 'internal' WHERE true")
            )
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        # Simulates a privileged operator bypassing triggers: detection, not prevention.
        connection.execute("SET session_replication_role = replica")
        connection.execute(
            "UPDATE evidence_record SET content = jsonb_set(content, '{tampered}', 'true') "
            "WHERE evidence_id = %s",
            (report_id,),
        )
    with pytest.raises(EvidenceDenied):
        world.evidence.read(world.p("a.reviewer"), EvidenceRef(tenant_id=TA, evidence_id=report_id))
    with pytest.raises(FindingDenied):
        world.findings.export_report(
            world.p("a.reviewer"),
            ExportRequest(
                tenant_id=TA,
                evidence_ids=(report_id,),
                classification_ceiling=Classification.CONFIDENTIAL,
            ),
        )
    reasons = admin_rows(
        "SELECT reason FROM audit_event WHERE resource_id = %s AND result = 'denied'", report_id
    )
    assert {"reason": "integrity_mismatch"} in reasons


# --------------------------------------------------------------------------- self-approval

NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
PURPOSE = "synthetic telemetry assessment"
APPROVERS: dict[str, tuple[UUID, frozenset[Role]]] = {
    "requester": (TA, frozenset({Role.ANALYST})),
    "dual": (TA, frozenset({Role.ANALYST, Role.ACTION_APPROVER})),
    "approver": (TA, frozenset({Role.ACTION_APPROVER})),
    "owner": (TA, frozenset({Role.ACTION_APPROVER})),
    "b_approver": (TB, frozenset({Role.ACTION_APPROVER})),
}


def test_self_approval_and_cross_tenant_approval_are_denied(
    engines: tuple[Engine, Engine],
) -> None:
    """A04, S06b, S01b, S04a: requester cannot approve itself; tenant B cannot approve A."""
    actors, memberships, sessions, creds, actor_ids = [], [], [], {}, {}
    for key, (tenant, roles) in APPROVERS.items():
        actor_id, membership_id, session_id = map(str, (uuid4(), uuid4(), uuid4()))
        credential = f"synthetic-eng016-{key}-{uuid4().hex}"
        actors.append(Actor(actor_id=actor_id))
        memberships.append(
            TenantMembership(
                membership_id=membership_id,
                actor_id=actor_id,
                tenant_id=str(tenant),
                roles=roles,
                allowed_purposes=frozenset({PURPOSE}),
            )
        )
        sessions.append(
            DevelopmentSession.from_credential(
                credential=credential,
                session_id=session_id,
                actor_id=actor_id,
                membership_id=membership_id,
                membership_version=1,
                issued_at=NOW - timedelta(minutes=1),
                expires_at=NOW + timedelta(hours=1),
            )
        )
        creds[key], actor_ids[key] = credential, actor_id
    provider = DevelopmentIdentityProvider(
        Settings(), actors=tuple(actors), memberships=tuple(memberships), sessions=tuple(sessions)
    )

    def p(key: str) -> Any:
        return provider.authenticate(
            credential=creds[key], required_purpose=PURPOSE, request_id=str(uuid4()), now=NOW
        )

    registry = AgentRegistry(synthetic_capabilities())
    agent = seal_agent(synthetic_agent().model_copy(update={"owner_id": actor_ids["owner"]}))
    on = date(2026, 12, 15)
    for record in (*synthetic_tools(), *synthetic_skills(), agent):
        registry.submit(record)
        registry.validate(record.kind, record.ref, "validator-1", on)
        registry.approve(record.kind, record.ref, "reviewer-1", on)
    policies = AutonomyPolicyRegistry()
    for tenant in (TA, TB):
        base = p1_default_policy(tenant).model_dump()
        base["read"] = AutonomyOutcome.REQUIRE_APPROVAL
        policies.publish(AutonomyPolicy.model_validate(base))
    service = ApprovalService(
        engines[0], validator=provider, clock=lambda: NOW, registry=registry, policies=policies
    )
    draft = ApprovalDraft(
        agent=COVERAGE_REVIEWER,
        tool=SAMPLE_READER,
        target="source:synthetic-network-a",
        arguments_hash=arguments_hash(
            ToolArguments(
                operation=QueryOperation.SAMPLE,
                fields=frozenset({"time"}),
                row_limit=10,
                byte_limit=1024,
            )
        ),
        evidence_refs=frozenset({"evidence:synthetic-case-1"}),
        ttl_seconds=600,
    )
    own = service.request_approval(p("dual"), draft)
    with pytest.raises(ApprovalDenied) as error:
        service.decide(p("dual"), own.approval_id, ApprovalVerdict.APPROVE)
    assert error.value.reason == "self_approval_denied"
    with pytest.raises(ApprovalDenied) as cross:
        service.decide(p("b_approver"), own.approval_id, ApprovalVerdict.APPROVE)
    missing = outcome(lambda: service.decide(p("b_approver"), uuid4(), ApprovalVerdict.APPROVE))
    assert ("ApprovalDenied", cross.value.reason) == missing
    assert count("approval_decision") == 0
    reasons = {r["reason"] for r in admin_rows("SELECT reason FROM audit_event")}
    assert "self_approval_denied" in reasons
