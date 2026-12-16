"""ENG-007 durable job contract tests (synthetic, no database)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest

from cdos.audit.service import AuditPhase, AuditRecord, AuditResult
from cdos.jobs.models import (
    JOB_AUDIT_REASONS,
    NON_RETRYABLE_ERROR_CODES,
    WORKER_ERROR_CODES,
    JobContractError,
    JobErrorCode,
    JobSubmission,
    JobType,
    parse_job_submission,
)
from cdos.jobs.service import JobService
from cdos.policy.engine import Operation

START = datetime(2026, 12, 1, tzinfo=UTC)
SENTINEL = "synthetic-sensitive-sentinel"


def raw_submission(**overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "job_type": "synthetic_noop",
        "idempotency_key": "job-key-0001",
        "parameters": {
            "kind": "synthetic_noop",
            "query": {
                "source_id": "source-a",
                "operation": "sample",
                "interval": {
                    "start": START.isoformat(),
                    "end": (START + timedelta(days=1)).isoformat(),
                },
                "fields": ["time"],
                "budget": {"max_rows": 10, "max_bytes": 1024, "deadline_seconds": 5},
            },
        },
    }
    values.update(overrides)
    return values


def test_valid_submission_has_stable_parameter_digest() -> None:
    first = parse_job_submission(raw_submission())
    second = parse_job_submission(raw_submission())
    assert first.job_type is JobType.SYNTHETIC_NOOP
    assert first.deadline_seconds == 30 and first.max_attempts == 2
    assert first.parameters_digest() == second.parameters_digest()
    assert len(first.parameters_digest()) == 64


@pytest.mark.parametrize(
    "overrides",
    [
        {"tenant_id": str(uuid4())},
        {"status": "succeeded"},
        {"fencing_token": 99},
        {"job_type": "shell"},
        {"job_type": "fixture_query"},
        {"idempotency_key": "short"},
        {"idempotency_key": f"{SENTINEL}/../x"},
        {"deadline_seconds": 31},
        {"deadline_seconds": 0},
        {"deadline_seconds": "10"},
        {"max_attempts": 3},
        {"max_attempts": 0},
        {"parameters": {"kind": "synthetic_noop", "query": {"query_string": SENTINEL}}},
        {"parameters": {"kind": "synthetic_noop", "command": SENTINEL}},
    ],
)
def test_invalid_submissions_fail_with_stable_error(overrides: dict[str, Any]) -> None:
    with pytest.raises(JobContractError) as error:
        parse_job_submission(raw_submission(**overrides))
    assert error.value.code == "invalid_request"
    assert SENTINEL not in str(error.value)


def test_submission_rejects_oversized_parameters() -> None:
    submission = parse_job_submission(raw_submission())
    with pytest.raises(ValueError):
        JobSubmission.model_validate(submission.model_dump() | {"idempotency_key": "x" * 65})


def test_error_code_sets_are_closed_and_disjoint() -> None:
    assert WORKER_ERROR_CODES.isdisjoint(NON_RETRYABLE_ERROR_CODES)
    assert {code.value for code in JobErrorCode} == {
        "executor_failed",
        "executor_timeout",
        "result_rejected",
        "lease_expired",
        "deadline_exceeded",
        "authorization_revoked",
        "version_changed",
        "query_invalid",
        "source_unavailable",
    }
    assert JobErrorCode.QUERY_INVALID in NON_RETRYABLE_ERROR_CODES
    assert JobErrorCode.SOURCE_UNAVAILABLE not in NON_RETRYABLE_ERROR_CODES
    # Query outcome codes are set by the service from the result state, never by a worker.
    assert WORKER_ERROR_CODES.isdisjoint(
        {JobErrorCode.QUERY_INVALID, JobErrorCode.SOURCE_UNAVAILABLE}
    )


@pytest.mark.parametrize("reason", sorted(JOB_AUDIT_REASONS))
def test_every_job_reason_is_a_valid_bounded_audit_reason(reason: str) -> None:
    record = AuditRecord(
        event_id=uuid4(),
        tenant_id=uuid4(),
        actor_id=uuid4(),
        membership_id=uuid4(),
        membership_version=1,
        session_id=uuid4(),
        request_id=uuid4(),
        decision_id=uuid4(),
        phase=AuditPhase.DECISION,
        result=AuditResult.DENIED,
        operation=Operation.ASSESS,
        resource_type="job",
        resource_id=uuid4(),
        purpose="synthetic telemetry assessment",
        policy_version="p1-evaluation-v1",
        reason=reason,
        event_at=START,
    )
    assert record.reason == reason


@pytest.mark.parametrize("lease_seconds", [0, 11])
def test_service_rejects_lease_outside_p1_bound(lease_seconds: int) -> None:
    with pytest.raises(ValueError):
        JobService(
            None,  # type: ignore[arg-type]
            validator=None,
            clock=lambda: START,
            catalog_version="2026.12.15-1",
            lease_seconds=lease_seconds,
        )


def fixture_submission(**parameter_overrides: Any) -> dict[str, Any]:
    raw = raw_submission(job_type="fixture_query")
    raw["parameters"] = dict(raw["parameters"], kind="fixture_query", **parameter_overrides)
    return raw


def test_fixture_query_is_enabled_and_validated() -> None:
    """ENG-012 enabled the type; its parameters are still strictly bounded."""
    from cdos.jobs.models import ENABLED_JOB_TYPES

    assert ENABLED_JOB_TYPES == frozenset({JobType.SYNTHETIC_NOOP, JobType.FIXTURE_QUERY})
    accepted = parse_job_submission(fixture_submission())
    assert accepted.job_type is JobType.FIXTURE_QUERY


@pytest.mark.parametrize(
    "raw",
    [
        # Type/kind mismatch in both directions.
        raw_submission(job_type="fixture_query"),
        dict(fixture_submission(), job_type="synthetic_noop"),
        # No caller path, fixture ID, tenant, URL or command on the job or the query.
        fixture_submission(path=f"../{SENTINEL}"),
        fixture_submission(fixture_id=SENTINEL),
        fixture_submission(tenant_id=str(uuid4())),
        fixture_submission(query={"source_id": "source-a", "url": f"http://{SENTINEL}"}),
        fixture_submission(query={"query_string": SENTINEL}),
        fixture_submission(query=None),
    ],
)
def test_invalid_fixture_query_submissions_are_rejected(raw: dict[str, Any]) -> None:
    with pytest.raises(JobContractError) as error:
        parse_job_submission(raw)
    assert SENTINEL not in str(error.value)


def _summary(state: str, reason: str | None = None, **extra: Any) -> Any:
    from cdos.jobs.models import QueryResultSummary

    values: dict[str, Any] = {
        "query_ref": "query-ref-1",
        "state": state,
        "reason": reason,
        "returned_count": 0,
        "returned_bytes": 24,
        "result_sha256": "0" * 64,
        "supports_no_matches": False,
    }
    if state in {"complete", "partial"}:
        values["retrieved_at"] = START
        values.setdefault("partial_reasons", ("deadline",) if state == "partial" else ())
    values.update(extra)
    return QueryResultSummary.model_validate(values)


@pytest.mark.parametrize(
    ("state", "reason", "status", "code"),
    [
        ("complete", None, "succeeded", None),
        ("partial", None, "succeeded", None),
        ("cancelled", "cancel_requested", "cancelled", None),
        ("denied", "no_matching_grant", "failed", "authorization_revoked"),
        ("invalid", "fixture_unknown", "failed", "query_invalid"),
        ("unavailable", "throttled", "failed", "source_unavailable"),
        ("failed", "source_timeout", "failed", "executor_timeout"),
        ("failed", "source_error", "failed", "executor_failed"),
    ],
)
def test_record_query_result_state_mapping(
    state: str, reason: str | None, status: str, code: str | None
) -> None:
    from cdos.jobs.service import _query_outcome

    job_status, error_code, _, _ = _query_outcome(_summary(state, reason))
    assert job_status.value == status
    assert (None if error_code is None else error_code.value) == code


def test_summary_only_claims_no_matches_for_complete_zero() -> None:
    assert _summary("complete", matched_count=0, supports_no_matches=True).supports_no_matches
    for state, extra in (("partial", {"matched_count": 0}), ("complete", {"matched_count": 3})):
        with pytest.raises(ValueError):
            _summary(state, supports_no_matches=True, **extra)
    with pytest.raises(ValueError):
        _summary("complete", reason="x" * 41)
