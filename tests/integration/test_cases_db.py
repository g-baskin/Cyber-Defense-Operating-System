"""ENG-036 integration: cases, verdicts, answers, timeline and export in PostgreSQL.

Trace: AGT-002 (synthetic portion), TEL-010; V10; S01 (RLS, cross-tenant), S04 (same-transaction
audit, append-only, rollback), S06 (agents propose only), S12 (redaction). Synthetic only.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError

from cdos.agents.models import Review, seal
from cdos.agents.registry import AgentRegistry
from cdos.agents.synthetic import (
    COVERAGE_REVIEWER,
    SYNTHETIC_AUTHOR,
    SYNTHETIC_TENANT_B,
    synthetic_agent,
    synthetic_capabilities,
    synthetic_skills,
    synthetic_tools,
)
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditRecord, AuditService
from cdos.cases.models import (
    AlertDraft,
    AnswerDraft,
    AnswerOutcome,
    CaseDraft,
    CaseStatus,
    Confidence,
    Determination,
    EvidenceCitation,
    LinkKind,
    ReviewDecision,
    Severity,
    VerdictDraft,
)
from cdos.cases.service import (
    CaseAuditUnavailable,
    CaseDenied,
    CaseService,
    PostgresCaseAuditWriter,
)
from cdos.detection import load_candidate_library
from cdos.evidence.models import (
    Classification,
    EvidenceDraft,
    EvidenceKind,
    RetentionClass,
    SealedEvidence,
    sha256_hex,
)
from cdos.evidence.service import EvidenceService
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService
from cdos.persistence.database import tenant_transaction

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TA, TB = TENANT_A.tenant_id, TENANT_B.tenant_id
START = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
END = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)
RATIONALE = "Scan breadth in the cited flow summary matches the alert technique and window."
TRUNCATE = (
    "TRUNCATE case_question_answer, case_verdict_review, case_verdict, case_timeline_event, "
    "case_link, investigation_case, security_alert, finding_status_event, finding, "
    "evidence_record, job_run, audit_event"
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL and AUDIT_URL and ADMIN_URL
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(TRUNCATE)
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=8, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(TRUNCATE)


def agent_registry() -> AgentRegistry:
    """Synthetic definitions approved for tests; the agent is scoped to tenant B only."""
    registry = AgentRegistry(synthetic_capabilities())
    agent = synthetic_agent()
    scoped = seal(
        agent.model_copy(
            update={
                "tenant_scope": frozenset({SYNTHETIC_TENANT_B}),
                "review": Review(author=SYNTHETIC_AUTHOR),
            }
        )
    )
    records = (*synthetic_tools(), *synthetic_skills(), scoped)
    for record in records:
        registry.submit(record)
    on = START.date()
    for record in records:
        registry.validate(record.kind, record.ref, "validator-1", on)
        registry.approve(record.kind, record.ref, "reviewer-1", on)
    return registry


class FailingWriter:
    def write(self, connection: Connection, record: AuditRecord) -> None:
        raise RuntimeError("synthetic audit outage")


class Env:
    def __init__(
        self, runtime: Engine, audit: Engine, ids: IdentityHarness, clock: FixedClock
    ) -> None:
        self.runtime, self.ids, self.clock = runtime, ids, clock
        self.evidence = EvidenceService(
            runtime,
            audit=AuditService(PostgresAuditAppender(audit), clock=clock),
            validator=ids.provider,
            clock=clock,
        )
        self.cases = self.service()
        self.jobs: dict[str, UUID] = {}

    def service(self, writer: Any = None) -> CaseService:
        return CaseService(
            self.runtime,
            validator=self.ids.provider,
            clock=self.clock,
            use_cases=load_candidate_library(),
            registry=agent_registry(),
            audit_writer=writer or PostgresCaseAuditWriter(),
        )

    def p(self, key: str) -> Any:
        return self.ids.authenticate(key)

    def job(self, tenant: str) -> UUID:
        if tenant not in self.jobs:
            submission = parse_job_submission(
                {
                    "job_type": "synthetic_noop",
                    "idempotency_key": f"eng036-cases-{tenant}",
                    "parameters": {
                        "kind": "synthetic_noop",
                        "query": {
                            "source_id": "source-f05",
                            "operation": "sample",
                            "interval": {"start": START.isoformat(), "end": END.isoformat()},
                            "fields": ["time"],
                            "budget": {"max_rows": 10, "max_bytes": 1024, "deadline_seconds": 5},
                        },
                    },
                }
            )
            service = JobService(
                self.runtime,
                validator=self.ids.provider,
                clock=self.clock,
                catalog_version="2026.12.15-1",
            )
            self.jobs[tenant] = service.submit(self.p(f"{tenant}.analyst"), submission).job_id
        return self.jobs[tenant]

    def seal(
        self,
        tenant: str = "a",
        content: dict[str, Any] | None = None,
        kind: EvidenceKind = EvidenceKind.QUERY_RESULT_SUMMARY,
        classification: Classification = Classification.INTERNAL,
    ) -> SealedEvidence:
        draft = EvidenceDraft(
            kind=kind,
            classification=classification,
            job_id=self.job(tenant),
            profile_version="network-traffic-1",
            mapping_version="none",
            schema_version="none",
            source_ref="fixture:network:sample-01",
            window_start=START,
            window_end=END,
            retention_class=RetentionClass.EVAL_90D,
            content=content or {"row_count": 3, "distinct_ports": 40},
        )
        return self.evidence.seal(self.p(f"{tenant}.admin"), draft)


def cite(record: SealedEvidence, digest: str | None = None) -> EvidenceCitation:
    return EvidenceCitation(
        evidence_id=record.evidence_id, content_digest=digest or record.content_digest
    )


def verdict(record: SealedEvidence, **overrides: Any) -> VerdictDraft:
    values: dict[str, Any] = {
        "determination": Determination.TRUE_POSITIVE,
        "confidence": Confidence.HIGH,
        "rationale_summary": RATIONALE,
        "evidence": (cite(record),),
    }
    return VerdictDraft(**(values | overrides))


@pytest.fixture
def env(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> Env:
    return Env(*engines, identity_harness, reference_clock)


def denied(call: Any) -> str:
    with pytest.raises(CaseDenied) as error:
        call()
    return error.value.reason


def scenario(env: Env) -> tuple[Any, UUID]:
    """One full synthetic investigation; returns (sealed export, case_id)."""
    admin, analyst = env.p("a.admin"), env.p("a.analyst")
    flows = env.seal(content={"row_count": 3, "distinct_ports": 40})
    zero = env.seal(
        content={
            "event_family": "network_traffic",
            "axes": [{"name": "observed", "state": "no", "reason": "complete_zero_in_scope"}],
        },
        kind=EvidenceKind.ASSESSMENT_OUTPUT,
    )
    alert = env.cases.create_alert(
        admin,
        AlertDraft(
            use_case_id="uc-net-service-scan",
            technique_id="T1046",
            severity=Severity.HIGH,
            title="Synthetic service scan from internal host",
            observed_at=END - timedelta(minutes=5),
            evidence=(cite(flows),),
        ),
    )
    case = env.cases.open_case(
        admin, CaseDraft(title="Synthetic scan case", severity=Severity.HIGH)
    )
    env.cases.link(admin, case.case_id, LinkKind.ALERT, alert.alert_id)
    env.cases.link(admin, case.case_id, LinkKind.EVIDENCE, flows.evidence_id, flows.content_digest)
    env.cases.assign_owner(admin, case.case_id, "team-network-a")
    env.cases.change_status(admin, case.case_id, CaseStatus.INVESTIGATING)
    env.cases.answer_question(
        analyst,
        case.case_id,
        AnswerDraft(
            question_id="q-net-scan-breadth",
            question_version="1.0.0",
            outcome=AnswerOutcome.EVIDENCE_SUPPORTED,
            evidence=(cite(flows),),
        ),
    )
    env.cases.answer_question(
        analyst,
        case.case_id,
        AnswerDraft(
            question_id="q-net-remote-access-sources",
            question_version="1.0.0",
            outcome=AnswerOutcome.UNKNOWN_DATA_UNAVAILABLE,
        ),
    )
    env.cases.answer_question(
        analyst,
        case.case_id,
        AnswerDraft(
            question_id="q-net-outbound-volume",
            question_version="1.0.0",
            outcome=AnswerOutcome.NO_MATCHING_ACTIVITY_COMPLETE_ZERO,
            evidence=(cite(zero),),
        ),
    )
    proposed = env.cases.propose_verdict(analyst, case.case_id, verdict(flows))
    assert denied(lambda: env.cases.change_status(admin, case.case_id, CaseStatus.CLOSED)) == (
        "confirmed_verdict_required"
    )
    env.cases.review_verdict(admin, case.case_id, proposed.verdict_id, ReviewDecision.CONFIRM)
    env.cases.change_status(admin, case.case_id, CaseStatus.CLOSED)
    sealed = env.cases.export_case(
        admin,
        case.case_id,
        classification=Classification.CONFIDENTIAL,
        job_id=env.job("a"),
        evidence=env.evidence,
    )
    return sealed, case.case_id


def test_lifecycle_export_replay_and_redaction(env: Env) -> None:
    first, case_one = scenario(env)
    second, case_two = scenario(env)
    assert case_one != case_two
    assert first.canonical_digest == second.canonical_digest
    assert first.evidence.evidence_id != second.evidence.evidence_id
    assert first.canonical_digest == sha256_hex(first.evidence.content["canonical"])
    assert first.evidence.kind is EvidenceKind.REPORT
    canonical = first.evidence.content["canonical"]
    assert str(case_one) not in str(canonical)
    assert canonical["case"]["status"] == "closed"
    assert canonical["verdicts"][0]["state"] == "confirmed"
    outcomes = {a["question_id"]: a["outcome"] for a in canonical["answers"]}
    assert outcomes["q-net-remote-access-sources"] == "unknown_data_unavailable"

    internal = env.cases.export_case(
        env.p("a.admin"),
        case_one,
        classification=Classification.INTERNAL,
        job_id=env.job("a"),
        evidence=env.evidence,
    )
    assert internal.evidence.redaction_state.value == "redacted"
    assert "team-network-a" not in str(internal.evidence.content)
    assert internal.canonical_digest != first.canonical_digest

    shown = env.cases.load_case(env.p("a.admin"), case_one)
    hidden = env.cases.load_case(env.p("a.analyst"), case_one)
    assert not shown.redacted and shown.document["case"]["owner_label"] == "team-network-a"
    assert hidden.redacted and "team-network-a" not in str(hidden.document)
    assert all("actor" not in event for event in hidden.document["timeline"])
    assert (
        denied(
            lambda: env.cases.export_case(
                env.p("a.reviewer"),
                case_one,
                classification=Classification.INTERNAL,
                job_id=env.job("a"),
                evidence=env.evidence,
            )
        )
        == "evidence_seal_denied"
    )


def test_evidence_chain_self_review_and_cross_tenant(env: Env) -> None:
    admin, analyst = env.p("a.admin"), env.p("a.analyst")
    flows = env.seal()
    other = env.seal("b")
    case = env.cases.open_case(
        admin, CaseDraft(title="Synthetic chain case", severity=Severity.LOW)
    )
    cid = case.case_id
    bad_digest = verdict(flows, evidence=(cite(flows, "0" * 64),))
    assert denied(lambda: env.cases.propose_verdict(analyst, cid, bad_digest)) == (
        "evidence_not_verified"
    )
    foreign = verdict(flows, evidence=(cite(other),))
    assert denied(lambda: env.cases.propose_verdict(analyst, cid, foreign)) == (
        "evidence_not_verified"
    )
    missing = verdict(
        flows, evidence=(EvidenceCitation(evidence_id=uuid4(), content_digest="1" * 64),)
    )
    assert (
        denied(lambda: env.cases.propose_verdict(analyst, cid, missing)) == "evidence_not_verified"
    )
    assert (
        denied(
            lambda: env.cases.answer_question(
                analyst,
                cid,
                AnswerDraft(
                    question_id="q-net-outbound-volume",
                    question_version="1.0.0",
                    outcome=AnswerOutcome.NO_MATCHING_ACTIVITY_COMPLETE_ZERO,
                    evidence=(cite(flows),),
                ),
            )
        )
        == "complete_zero_required"
    )

    own = env.cases.propose_verdict(admin, cid, verdict(flows))
    assert (
        denied(lambda: env.cases.review_verdict(admin, cid, own.verdict_id, ReviewDecision.CONFIRM))
        == "self_review_denied"
    )
    by_analyst = env.cases.propose_verdict(analyst, cid, verdict(flows))
    assert (
        denied(
            lambda: env.cases.review_verdict(analyst, cid, own.verdict_id, ReviewDecision.CONFIRM)
        )
        == "operation_not_allowed"
    )
    env.cases.review_verdict(admin, cid, by_analyst.verdict_id, ReviewDecision.REJECT)
    assert (
        denied(
            lambda: env.cases.review_verdict(
                admin, cid, by_analyst.verdict_id, ReviewDecision.CONFIRM
            )
        )
        == "verdict_already_reviewed"
    )

    b_admin = env.p("b.admin")
    assert denied(lambda: env.cases.load_case(b_admin, cid)) == "case_not_found"
    assert denied(lambda: env.cases.change_status(b_admin, cid, CaseStatus.INVESTIGATING)) == (
        "case_not_found"
    )
    assert (
        denied(
            lambda: env.cases.export_case(
                b_admin,
                cid,
                classification=Classification.INTERNAL,
                job_id=env.job("b"),
                evidence=env.evidence,
            )
        )
        == "case_not_found"
    )
    with tenant_transaction(env.runtime, TB) as connection:
        for table in ("investigation_case", "case_timeline_event", "case_verdict"):
            query = text(f"SELECT count(*) FROM {table}")  # noqa: S608 - fixed allowlist
            assert connection.scalar(query) == 0
    with tenant_transaction(env.runtime, TA) as connection:
        assert connection.scalar(text("SELECT count(*) FROM case_verdict")) == 2

    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL) as connection:
        rows = connection.execute(
            "SELECT reason, count(*) FROM audit_event WHERE resource_type = 'case' "
            "AND result = 'denied' GROUP BY reason"
        ).fetchall()
    reasons = dict(rows)
    assert reasons["evidence_not_verified"] == 3 and reasons["self_review_denied"] == 1
    assert reasons["case_not_found"] == 3


def test_agent_verdict_stays_proposed(env: Env) -> None:
    admin, worker = env.p("b.admin"), env.p("b.worker")
    flows = env.seal("b")
    case = env.cases.open_case(
        admin, CaseDraft(title="Synthetic agent case", severity=Severity.MEDIUM)
    )
    cid = case.case_id
    assert denied(lambda: env.cases.propose_verdict(worker, cid, verdict(flows))) == (
        "agent_ref_required"
    )
    unknown = COVERAGE_REVIEWER.model_copy(update={"version": "9.9.9"})
    assert (
        denied(lambda: env.cases.propose_verdict(worker, cid, verdict(flows, agent=unknown)))
        == "agent_not_approved"
    )
    proposal = env.cases.propose_verdict(worker, cid, verdict(flows, agent=COVERAGE_REVIEWER))
    assert proposal.author_kind.value == "agent"
    assert (
        denied(
            lambda: env.cases.review_verdict(
                worker, cid, proposal.verdict_id, ReviewDecision.CONFIRM
            )
        )
        == "operation_not_allowed"
    )
    assert denied(lambda: env.cases.change_status(worker, cid, CaseStatus.CLOSED)) == (
        "operation_not_allowed"
    )
    document = env.cases.load_case(admin, cid).document
    assert document["verdicts"][0]["state"] == "proposed"
    assert document["timeline"][-1]["actor_kind"] == "agent"
    env.cases.review_verdict(admin, cid, proposal.verdict_id, ReviewDecision.CONFIRM)
    assert env.cases.load_case(admin, cid).document["verdicts"][0]["state"] == "confirmed"
    # The agent definition is scoped to tenant B; tenant A has no worker identity at all.


def test_timeline_append_only_and_review_trigger(env: Env) -> None:
    admin, analyst = env.p("a.admin"), env.p("a.analyst")
    flows = env.seal()
    case = env.cases.open_case(admin, CaseDraft(title="Synthetic db case", severity=Severity.LOW))
    proposal = env.cases.propose_verdict(analyst, case.case_id, verdict(flows))
    with pytest.raises(DBAPIError):
        with tenant_transaction(env.runtime, TA) as connection:
            connection.execute(text("UPDATE case_timeline_event SET value = 'closed'"))
    with pytest.raises(DBAPIError):
        with tenant_transaction(env.runtime, TA) as connection:
            connection.execute(text("DELETE FROM case_verdict"))
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        for statement in (
            "UPDATE case_timeline_event SET value = 'closed'",
            "DELETE FROM case_timeline_event",
            "UPDATE case_verdict SET determination = 'false_positive'",
            "DELETE FROM investigation_case",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                connection.execute(statement)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):  # self-review trigger
            connection.execute(
                "INSERT INTO case_verdict_review VALUES (%s, %s, %s, 'confirm', now())",
                (TA, proposal.verdict_id, proposal.author_id),
            )
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                "INSERT INTO case_verdict VALUES (%s, %s, %s, 'true_positive', 'high', %s, "
                "'[]'::jsonb, %s, 'human', NULL, now())",
                (TA, uuid4(), case.case_id, RATIONALE, uuid4()),
            )


def test_audit_failure_rolls_back_the_change(env: Env) -> None:
    failing = env.service(FailingWriter())
    with pytest.raises(CaseAuditUnavailable):
        failing.open_case(
            env.p("a.admin"), CaseDraft(title="Synthetic lost case", severity=Severity.LOW)
        )
    with tenant_transaction(env.runtime, TA) as connection:
        assert connection.scalar(text("SELECT count(*) FROM investigation_case")) == 0
        assert connection.scalar(text("SELECT count(*) FROM case_timeline_event")) == 0


def test_citations_above_clearance_look_unavailable(env: Env) -> None:
    admin, analyst = env.p("a.admin"), env.p("a.analyst")
    secret = env.seal(content={"row_count": 1}, classification=Classification.CONFIDENTIAL)
    zero = env.seal(
        content={
            "event_family": "network_traffic",
            "axes": [{"name": "observed", "state": "no", "reason": "complete_zero_in_scope"}],
        },
        kind=EvidenceKind.ASSESSMENT_OUTPUT,
        classification=Classification.CONFIDENTIAL,
    )
    case = env.cases.open_case(
        admin, CaseDraft(title="Synthetic clearance case", severity=Severity.LOW)
    )
    cid = case.case_id
    assert denied(lambda: env.cases.propose_verdict(analyst, cid, verdict(secret))) == (
        "evidence_not_verified"
    )
    missing = EvidenceCitation(evidence_id=uuid4(), content_digest=secret.content_digest)
    assert (
        denied(
            lambda: env.cases.propose_verdict(analyst, cid, verdict(secret, evidence=(missing,)))
        )
        == "evidence_not_verified"
    )  # identical response to a nonexistent record

    def zero_answer(key: str) -> Any:
        return env.cases.answer_question(
            env.p(key),
            cid,
            AnswerDraft(
                question_id="q-net-outbound-volume",
                question_version="1.0.0",
                outcome=AnswerOutcome.NO_MATCHING_ACTIVITY_COMPLETE_ZERO,
                evidence=(cite(zero),),
            ),
        )

    # Not complete_zero_required: the confidential content is never inspected for an analyst.
    assert denied(lambda: zero_answer("a.analyst")) == "evidence_not_verified"
    assert env.cases.propose_verdict(admin, cid, verdict(secret)).author_kind.value == "human"
    assert zero_answer("a.admin").outcome is AnswerOutcome.NO_MATCHING_ACTIVITY_COMPLETE_ZERO


def test_concurrent_mutations_get_sequential_timeline(env: Env) -> None:
    admin = env.p("a.admin")
    flows = env.seal()
    case = env.cases.open_case(admin, CaseDraft(title="Synthetic race case", severity=Severity.LOW))
    cid = case.case_id
    workers = 6
    barrier = threading.Barrier(workers)
    errors: list[BaseException] = []

    def mutate(index: int) -> None:
        try:
            barrier.wait(timeout=30)
            if index % 2:
                env.cases.assign_owner(admin, cid, f"team-race-{index}")
            else:
                env.cases.propose_verdict(env.p("a.analyst"), cid, verdict(flows))
        except BaseException as error:  # noqa: BLE001 - collected and asserted below
            errors.append(error)

    threads = [threading.Thread(target=mutate, args=(i,)) for i in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert not errors
    timeline = env.cases.load_case(admin, cid).document["timeline"]
    assert [event["sequence"] for event in timeline] == list(range(1, workers + 2))
