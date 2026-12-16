"""ENG-023a /api/v1/jobs/{id}: ENG-007 job summary (no lease, fencing or idempotency data).

The job service authorizes and audits in the job transaction. Absent and other-tenant jobs both
answer 404; policy denials (role, revoked identity) answer 403 before any lookup.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import AwareDatetime, BaseModel, ConfigDict

from cdos.api.routes.common import (
    ERROR_RESPONSES,
    RouteContext,
    audit_unavailable,
    denied,
    not_found,
    service_unavailable,
)
from cdos.domain.identity import PrincipalContext
from cdos.jobs.models import JobErrorCode, JobRecord, JobStatus, JobType, QueryResultSummary
from cdos.jobs.service import JobAuditUnavailable, JobDenied, JobServiceUnavailable

_NOT_FOUND_REASONS = frozenset({"job_not_found", "cross_tenant_scope"})


class JobSummaryView(BaseModel):
    model_config = ConfigDict(frozen=True)

    job_id: UUID
    job_type: JobType
    status: JobStatus
    attempt_count: int
    max_attempts: int
    deadline_at: AwareDatetime
    error_code: JobErrorCode | None
    created_at: AwareDatetime
    updated_at: AwareDatetime
    result_summary: QueryResultSummary | None

    @classmethod
    def of(cls, record: JobRecord) -> "JobSummaryView":
        return cls(
            job_id=record.job_id,
            job_type=record.job_type,
            status=record.status,
            attempt_count=record.attempt_count,
            max_attempts=record.max_attempts,
            deadline_at=record.deadline_at,
            error_code=record.error_code,
            created_at=record.created_at,
            updated_at=record.updated_at,
            result_summary=record.result_summary,
        )


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"], responses=ERROR_RESPONSES)

    @router.get("/{job_id}", response_model=JobSummaryView, summary="Job summary")
    def get_job(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        job_id: UUID,
    ) -> JobSummaryView:
        reader = ctx.require(ctx.services.jobs, principal)
        try:
            record = reader.get(principal, job_id)
        except JobDenied as error:
            if error.reason in _NOT_FOUND_REASONS:
                raise not_found(principal.request_id) from None
            raise denied(principal.request_id) from None
        except JobAuditUnavailable:
            raise audit_unavailable(principal.request_id) from None
        except JobServiceUnavailable:
            raise service_unavailable(principal.request_id) from None
        return JobSummaryView.of(record)

    return router
