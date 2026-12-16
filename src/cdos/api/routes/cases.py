"""ENG-036b /api/v1 cases, alerts and investigation questions (reads and POST writes).

Trust boundary: the tenant and actor come only from the bearer-token principal; cookies are never
read. Every case read and write goes through ``CaseService`` (policy, change and protected audit
in one transaction). A case of another tenant answers the same 404 as a missing case. Write
bodies are strict JSON (extra fields rejected, bounded strings and lists) behind a request-size
limit, and every error leaves as a fixed code with no caller input, SQL or exception text.
"""

from collections.abc import Callable
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from cdos.agents.models import DefinitionRef
from cdos.api.errors import CDOSAPIError, ErrorResponse
from cdos.api.routes.common import (
    DEFAULT_PAGE_SIZE,
    KNOWLEDGE_RESOURCE_TYPE,
    Cursor,
    Limit,
    Page,
    RouteContext,
    api_error,
    audit_unavailable,
    decode_cursor,
    denied,
    encode_cursor,
    not_found,
    page_items,
    service_unavailable,
    uuid_cursor,
)
from cdos.cases.models import (
    AnswerDraft,
    AnswerOutcome,
    CaseDraft,
    CaseStatus,
    Confidence,
    Determination,
    EvidenceCitation,
    LinkKind,
    OwnerLabel,
    ReviewDecision,
    Severity,
    VerdictDraft,
)
from cdos.cases.questions import QUESTIONS_V1
from cdos.cases.service import CaseAuditUnavailable, CaseDenied, CaseUnavailable
from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import Classification, Digest, EvidenceContractError
from cdos.evidence.redaction import RedactionUnavailable
from cdos.evidence.service import EvidenceAuditUnavailable, EvidenceUnavailable
from cdos.policy.engine import Operation

MAX_BODY_BYTES = 16_384

# Reason -> (status, stable code). Anything not listed is a 403 authorization_denied.
_NOT_FOUND = frozenset({"case_not_found", "verdict_not_found", "alert_not_found"})
_CONFLICT = frozenset(
    {
        "link_exists",
        "answer_exists",
        "verdict_already_reviewed",
        "invalid_transition",
        "confirmed_verdict_required",
    }
)
_UNPROCESSABLE = frozenset(
    {
        "evidence_not_verified",
        "finding_not_found",
        "use_case_unknown",
        "technique_not_in_use_case",
        "question_unknown",
        "complete_zero_required",
        "agent_ref_required",
    }
)
CASE_ERROR_CODES = _CONFLICT | _UNPROCESSABLE | {"request_too_large", "unsupported_media_type"}
WRITE_RESPONSES: dict[int | str, dict[str, Any]] = {
    status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 413, 415, 422, 503)
}
READ_RESPONSES: dict[int | str, dict[str, Any]] = {
    status: {"model": ErrorResponse} for status in (401, 403, 404, 422, 503)
}


class _Body(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class LinkBody(_Body):
    kind: LinkKind
    target_id: UUID
    content_digest: Digest | None = None


class StatusBody(_Body):
    to_status: CaseStatus


class OwnerBody(_Body):
    owner_label: OwnerLabel


class VerdictBody(_Body):
    determination: Determination
    confidence: Confidence
    rationale_summary: str = Field(min_length=20, max_length=500)
    evidence: list[EvidenceCitation] = Field(min_length=1, max_length=20)
    agent: DefinitionRef | None = None


class ReviewBody(_Body):
    decision: ReviewDecision


class AnswerBody(_Body):
    question_id: str = Field(max_length=80)
    question_version: str = Field(max_length=20)
    outcome: AnswerOutcome
    evidence: list[EvidenceCitation] = Field(default_factory=list, max_length=20)
    agent: DefinitionRef | None = None


class ExportBody(_Body):
    classification: Literal["internal", "confidential"]
    job_id: UUID


class CaseSummaryView(BaseModel):
    model_config = ConfigDict(frozen=True)

    case_id: UUID
    title: str
    severity: Severity
    status: CaseStatus
    created_at: AwareDatetime


class CaseDetailView(BaseModel):
    model_config = ConfigDict(frozen=True)

    case_id: UUID
    redacted: bool
    document: dict[str, Any]
    index: dict[str, Any]


class TimelineItemView(BaseModel):
    model_config = ConfigDict(frozen=True)

    sequence: int
    kind: str
    actor_kind: str
    actor: str | None = None
    value: str | None
    ref: str | None


class AlertView(BaseModel):
    model_config = ConfigDict(frozen=True)

    alert_id: UUID
    use_case_id: str
    use_case_version: str
    technique_id: str
    severity: Severity
    title: str
    observed_at: AwareDatetime
    evidence: list[EvidenceCitation]


class QuestionView(BaseModel):
    model_config = ConfigDict(frozen=True)

    question_id: str
    version: str
    text: str
    techniques: list[str]
    data_components: list[str]
    event_family: str
    required_fields: list[str]


class WriteResult(BaseModel):
    """Minimal acknowledgement; full state is read back through the audited GET routes."""

    model_config = ConfigDict(frozen=True)

    case_id: UUID
    kind: str
    ref_id: UUID | None = None
    sequence: int | None = None
    state: str | None = None


class ExportView(BaseModel):
    model_config = ConfigDict(frozen=True)

    case_id: UUID
    evidence_id: UUID
    classification: Classification
    redaction_state: str
    canonical_digest: str
    content_digest: str


def _map[T](principal: PrincipalContext, call: Callable[[], T]) -> T:
    try:
        return call()
    except CaseDenied as error:
        reason = error.reason
        if reason in _NOT_FOUND:
            raise not_found(principal.request_id) from None
        if reason in _CONFLICT:
            raise api_error(principal.request_id, 409, reason, "The request conflicts.") from None
        if reason in _UNPROCESSABLE:
            raise api_error(
                principal.request_id, 422, reason, "The request was rejected."
            ) from None
        raise denied(principal.request_id) from None
    except (CaseAuditUnavailable, EvidenceAuditUnavailable):
        raise audit_unavailable(principal.request_id) from None
    except (CaseUnavailable, EvidenceUnavailable, RedactionUnavailable, EvidenceContractError):
        # Evidence-store failures (e.g. during export sealing) fail closed without detail.
        raise service_unavailable(principal.request_id) from None


async def json_body_limit(request: Request) -> None:
    """Bearer-only JSON writes. The byte cap itself is enforced by ``BodyLimitMiddleware``
    while the body streams in; the length check here is defence in depth."""
    request_id = request.state.request_id
    media = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media != "application/json":
        raise CDOSAPIError(
            status_code=415,
            code="unsupported_media_type",
            message="Request bodies must be application/json.",
            request_id=request_id,
        )
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
        raise _too_large(request_id)
    if len(await request.body()) > MAX_BODY_BYTES:
        raise _too_large(request_id)


def _too_large(request_id: str) -> CDOSAPIError:
    return CDOSAPIError(
        status_code=413,
        code="request_too_large",
        message="The request body is too large.",
        request_id=request_id,
    )


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["cases"])
    Principal = Annotated[PrincipalContext, Depends(ctx.principal)]
    Limited = Annotated[None, Depends(json_body_limit)]

    def service(principal: PrincipalContext) -> Any:
        return ctx.require(ctx.services.cases, principal)

    # -- reads ---------------------------------------------------------------------------------

    @router.get(
        "/cases", response_model=Page[CaseSummaryView], responses=READ_RESPONSES, summary="Cases"
    )
    def list_cases(
        principal: Principal,
        _guard: Annotated[None, Depends(ctx.query_guard())],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
    ) -> Page[CaseSummaryView]:
        cases = service(principal)
        after = uuid_cursor(cursor, principal.request_id)
        items, last = _map(principal, lambda: cases.list_cases(principal, limit=limit, after=after))
        return Page(
            items=[CaseSummaryView.model_validate(i.model_dump()) for i in items],
            limit=limit,
            next_cursor=encode_cursor(str(last)) if last else None,
        )

    @router.get(
        "/cases/{case_id}",
        response_model=CaseDetailView,
        responses=READ_RESPONSES,
        summary="Case detail (people redacted below confidential clearance)",
    )
    def get_case(
        principal: Principal,
        _guard: Annotated[None, Depends(ctx.query_guard())],
        case_id: UUID,
    ) -> CaseDetailView:
        cases = service(principal)
        read = _map(principal, lambda: cases.load_case(principal, case_id))
        return CaseDetailView(
            case_id=case_id, redacted=read.redacted, document=read.document, index=read.index
        )

    @router.get(
        "/cases/{case_id}/timeline",
        response_model=Page[TimelineItemView],
        responses=READ_RESPONSES,
        summary="Case timeline (append-only, ordered by sequence)",
    )
    def get_timeline(
        principal: Principal,
        _guard: Annotated[None, Depends(ctx.query_guard())],
        case_id: UUID,
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
    ) -> Page[TimelineItemView]:
        cases = service(principal)
        after = decode_cursor(cursor, principal.request_id)
        read = _map(principal, lambda: cases.load_case(principal, case_id))
        events = [TimelineItemView.model_validate(e) for e in read.document["timeline"]]
        chunk, next_cursor = page_items(
            events, key=lambda e: f"{e.sequence:010d}", after=after, limit=limit
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    @router.get(
        "/alerts", response_model=Page[AlertView], responses=READ_RESPONSES, summary="Alerts"
    )
    def list_alerts(
        principal: Principal,
        _guard: Annotated[None, Depends(ctx.query_guard())],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
    ) -> Page[AlertView]:
        cases = service(principal)
        after = uuid_cursor(cursor, principal.request_id)
        items, last = _map(
            principal, lambda: cases.list_alerts(principal, limit=limit, after=after)
        )
        return Page(
            items=[
                AlertView.model_validate(
                    i.model_dump(exclude={"tenant_id", "created_by", "created_at"})
                )
                for i in items
            ],
            limit=limit,
            next_cursor=encode_cursor(str(last)) if last else None,
        )

    @router.get(
        "/investigation-questions",
        response_model=Page[QuestionView],
        responses=READ_RESPONSES,
        summary="Investigation question library (versioned, mapped to required data)",
    )
    def list_questions(
        principal: Principal,
        _guard: Annotated[None, Depends(ctx.query_guard())],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
    ) -> Page[QuestionView]:
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[QuestionView], str | None]:
            views = [QuestionView.model_validate(q.model_dump()) for q in QUESTIONS_V1.questions]
            return page_items(
                views, key=lambda q: f"{q.question_id}@{q.version}", after=after, limit=limit
            )

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type=KNOWLEDGE_RESOURCE_TYPE, operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    # -- writes (POST, strict JSON) -----------------------------------------------------------

    def post(
        path: str, summary: str, status_code: int = 200
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        return router.post(
            path,
            status_code=status_code,
            response_model=WriteResult if "export" not in path else ExportView,
            responses=WRITE_RESPONSES,
            summary=summary,
        )

    @post("/cases", "Open a case", 201)
    def open_case(_limit: Limited, principal: Principal, body: CaseDraft) -> WriteResult:
        case = _map(principal, lambda: service(principal).open_case(principal, body))
        return WriteResult(case_id=case.case_id, kind="case_opened", state="open")

    @post("/cases/{case_id}/links", "Link an alert, finding or sealed evidence", 201)
    def link(_limit: Limited, principal: Principal, case_id: UUID, body: LinkBody) -> WriteResult:
        cases = service(principal)
        record = _map(
            principal,
            lambda: cases.link(principal, case_id, body.kind, body.target_id, body.content_digest),
        )
        return WriteResult(
            case_id=case_id, kind=f"{record.kind.value}_linked", ref_id=body.target_id
        )

    @post("/cases/{case_id}/status", "Change case status")
    def change_status(
        _limit: Limited, principal: Principal, case_id: UUID, body: StatusBody
    ) -> WriteResult:
        cases = service(principal)
        event = _map(principal, lambda: cases.change_status(principal, case_id, body.to_status))
        return WriteResult(
            case_id=case_id, kind=event.kind.value, sequence=event.sequence, state=event.value
        )

    @post("/cases/{case_id}/owner", "Assign the case owner")
    def assign_owner(
        _limit: Limited, principal: Principal, case_id: UUID, body: OwnerBody
    ) -> WriteResult:
        cases = service(principal)
        event = _map(principal, lambda: cases.assign_owner(principal, case_id, body.owner_label))
        return WriteResult(case_id=case_id, kind=event.kind.value, sequence=event.sequence)

    @post("/cases/{case_id}/verdicts", "Propose a verdict (always starts proposed)", 201)
    def propose_verdict(
        _limit: Limited, principal: Principal, case_id: UUID, body: VerdictBody
    ) -> WriteResult:
        cases = service(principal)
        try:
            draft = VerdictDraft(
                **body.model_dump(exclude={"evidence"}), evidence=tuple(body.evidence)
            )
        except ValueError:
            raise api_error(
                principal.request_id, 422, "invalid_request", "The request contract is invalid."
            ) from None
        verdict = _map(principal, lambda: cases.propose_verdict(principal, case_id, draft))
        return WriteResult(
            case_id=case_id, kind="verdict_proposed", ref_id=verdict.verdict_id, state="proposed"
        )

    @post("/cases/{case_id}/verdicts/{verdict_id}/review", "Confirm or reject a verdict")
    def review_verdict(
        _limit: Limited,
        principal: Principal,
        case_id: UUID,
        verdict_id: UUID,
        body: ReviewBody,
    ) -> WriteResult:
        cases = service(principal)
        review = _map(
            principal, lambda: cases.review_verdict(principal, case_id, verdict_id, body.decision)
        )
        state = "confirmed" if review.decision is ReviewDecision.CONFIRM else "rejected"
        return WriteResult(case_id=case_id, kind="verdict_reviewed", ref_id=verdict_id, state=state)

    @post("/cases/{case_id}/answers", "Answer an investigation question", 201)
    def answer_question(
        _limit: Limited, principal: Principal, case_id: UUID, body: AnswerBody
    ) -> WriteResult:
        cases = service(principal)
        try:
            draft = AnswerDraft(
                **body.model_dump(exclude={"evidence"}), evidence=tuple(body.evidence)
            )
        except ValueError:
            raise api_error(
                principal.request_id, 422, "invalid_request", "The request contract is invalid."
            ) from None
        answer = _map(principal, lambda: cases.answer_question(principal, case_id, draft))
        return WriteResult(case_id=case_id, kind="question_answered", state=answer.outcome.value)

    @post("/cases/{case_id}/export", "Seal the canonical case export as evidence", 201)
    def export_case(
        _limit: Limited, principal: Principal, case_id: UUID, body: ExportBody
    ) -> ExportView:
        cases = service(principal)
        sealer = ctx.require(ctx.services.case_evidence, principal)
        sealed = _map(
            principal,
            lambda: cases.export_case(
                principal,
                case_id,
                classification=Classification(body.classification),
                job_id=body.job_id,
                evidence=sealer,
            ),
        )
        return ExportView(
            case_id=case_id,
            evidence_id=sealed.evidence.evidence_id,
            classification=sealed.evidence.classification,
            redaction_state=sealed.evidence.redaction_state.value,
            canonical_digest=sealed.canonical_digest,
            content_digest=sealed.evidence.content_digest,
        )

    return router


__all__ = ["CASE_ERROR_CODES", "MAX_BODY_BYTES", "build"]
