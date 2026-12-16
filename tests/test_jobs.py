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
    }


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
