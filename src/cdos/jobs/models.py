"""Durable job contracts: closed job types, bounded parameters, states and stable codes.

A ``JobSubmission`` carries no tenant, principal, lease or status. Identity and tenant come
only from the server-derived principal; all state is server-owned.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StringConstraints,
    ValidationError,
    model_validator,
)

from cdos.connectors.query import QuerySpec

# Proposed P1 local evaluation ceilings (validation plan section 5); not measured capacity.
P1_MAX_JOB_SECONDS = 30
P1_MAX_ATTEMPTS = 2
P1_MAX_ACTIVE_PER_TENANT = 1
P1_MAX_QUEUED_PER_TENANT = 5
P1_MAX_LEASE_SECONDS = 10
# ENG-007 contract choices, not taken from the validation plan.
MAX_PARAMETER_BYTES = 16_384
EXPIRY_BATCH_SIZE = 20


class JobType(StrEnum):
    SYNTHETIC_NOOP = "synthetic_noop"
    # Reserved for the ENG-012 fixture adapter; submissions are denied until it is enabled.
    FIXTURE_QUERY = "fixture_query"


ENABLED_JOB_TYPES = frozenset({JobType.SYNTHETIC_NOOP})


class JobStatus(StrEnum):
    QUEUED = "queued"
    LEASED = "leased"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


ACTIVE_STATUSES = frozenset({JobStatus.LEASED, JobStatus.RUNNING})
TERMINAL_STATUSES = frozenset(
    {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED, JobStatus.TIMED_OUT}
)


class JobErrorCode(StrEnum):
    """Bounded stored failure codes. Raw exception text is never persisted."""

    EXECUTOR_FAILED = "executor_failed"
    EXECUTOR_TIMEOUT = "executor_timeout"
    RESULT_REJECTED = "result_rejected"
    LEASE_EXPIRED = "lease_expired"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    AUTHORIZATION_REVOKED = "authorization_revoked"
    VERSION_CHANGED = "version_changed"


WORKER_ERROR_CODES = frozenset(
    {JobErrorCode.EXECUTOR_FAILED, JobErrorCode.EXECUTOR_TIMEOUT, JobErrorCode.RESULT_REJECTED}
)
NON_RETRYABLE_ERROR_CODES = frozenset(
    {JobErrorCode.AUTHORIZATION_REVOKED, JobErrorCode.VERSION_CHANGED}
)


class JobDenialReason(StrEnum):
    JOB_NOT_FOUND = "job_not_found"
    STALE_FENCING_TOKEN = "stale_fencing_token"  # noqa: S105 - denial code, not a secret
    INVALID_TRANSITION = "invalid_transition"
    RETRY_LIMIT_REACHED = "retry_limit_reached"
    NOT_RETRYABLE = "not_retryable"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    LEASE_EXPIRED = "lease_expired"
    IDEMPOTENCY_CONFLICT = "idempotency_conflict"
    QUEUE_QUOTA_EXCEEDED = "queue_quota_exceeded"
    JOB_TYPE_NOT_ENABLED = "job_type_not_enabled"
    CATALOG_VERSION_MISMATCH = "catalog_version_mismatch"
    ERROR_CODE_NOT_ALLOWED = "error_code_not_allowed"


class JobTransition(StrEnum):
    """Audit outcome reasons for job operations."""

    JOB_QUEUED = "job_queued"
    JOB_SUBMIT_REPLAYED = "job_submit_replayed"
    JOB_READ = "job_read"
    JOB_LEASED = "job_leased"
    JOB_RUNNING = "job_running"
    LEASE_RENEWED = "lease_renewed"
    JOB_SUCCEEDED = "job_succeeded"
    JOB_FAILED = "job_failed"
    JOB_CANCELLED = "job_cancelled"
    JOB_TIMED_OUT = "job_timed_out"
    JOB_REQUEUED = "job_requeued"


JOB_AUDIT_REASONS = frozenset(
    {reason.value for reason in JobDenialReason} | {reason.value for reason in JobTransition}
)

IdempotencyKey = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{8,64}$")]


class SyntheticNoopParameters(BaseModel):
    """Test-only job: the query references the ENG-006 contract and is never executed."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["synthetic_noop"] = "synthetic_noop"
    query: QuerySpec


class FixtureQueryParameters(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["fixture_query"] = "fixture_query"
    query: QuerySpec


JobParameters = Annotated[
    SyntheticNoopParameters | FixtureQueryParameters, Field(discriminator="kind")
]


class JobContractError(Exception):
    """Stable, minimized submission validation failure. Never echoes caller input."""

    code = "invalid_request"
    safe_message = "The job request is invalid."

    def __init__(self) -> None:
        super().__init__(self.safe_message)


class JobSubmission(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    job_type: JobType
    idempotency_key: IdempotencyKey
    parameters: JobParameters
    deadline_seconds: StrictInt = Field(default=P1_MAX_JOB_SECONDS, ge=1, le=P1_MAX_JOB_SECONDS)
    max_attempts: StrictInt = Field(default=P1_MAX_ATTEMPTS, ge=1, le=P1_MAX_ATTEMPTS)

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        if self.parameters.kind != self.job_type.value:
            raise ValueError("parameter kind must match job type")
        if len(self.canonical_parameters()) > MAX_PARAMETER_BYTES:
            raise ValueError("parameters too large")
        return self

    def canonical_parameters(self) -> bytes:
        value = self.parameters.model_dump(mode="json")
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def parameters_digest(self) -> str:
        return hashlib.sha256(self.canonical_parameters()).hexdigest()


def parse_job_submission(raw: object) -> JobSubmission:
    try:
        return JobSubmission.model_validate(raw)
    except ValidationError:
        raise JobContractError() from None


class JobRecord(BaseModel):
    """Server-authored job view; never contains credentials or raw error text."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    job_id: UUID
    job_type: JobType
    status: JobStatus
    idempotency_key: IdempotencyKey
    parameters_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    policy_version: str
    catalog_version: str
    attempt_count: int = Field(ge=0, le=P1_MAX_ATTEMPTS)
    max_attempts: int = Field(ge=1, le=P1_MAX_ATTEMPTS)
    fencing_token: int = Field(ge=0)
    lease_owner: UUID | None
    lease_expires_at: AwareDatetime | None
    deadline_at: AwareDatetime
    error_code: JobErrorCode | None
    submitter_actor_id: UUID
    created_at: AwareDatetime
    updated_at: AwareDatetime


class JobLease(BaseModel):
    """Capability held by one worker attempt; stale once the fencing token moves on."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    job_id: UUID
    worker_id: UUID
    fencing_token: int = Field(ge=1)
    attempt: int = Field(ge=1, le=P1_MAX_ATTEMPTS)
    lease_expires_at: AwareDatetime
    deadline_at: AwareDatetime
    job_type: JobType
    parameters: JobParameters

    def expired(self, now: datetime) -> bool:
        return now >= self.lease_expires_at
