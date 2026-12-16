"""Shared ENG-023a read-only workspace route plumbing.

Trust boundary: every route takes the verified ``PrincipalContext`` from the bearer-token
dependency; the tenant is never read from the URL, query or headers. Reads go through the policy
engine and ``AuditService.execute_read`` (or a service that does so internally), and every error
leaves as a fixed code from ``ERROR_CODES`` with no caller input, SQL or exception text.
"""

import base64
import binascii
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Protocol
from uuid import UUID

from fastapi import Depends, Query, Request
from pydantic import BaseModel, ConfigDict

from cdos.agents.registry import AgentRegistry
from cdos.ai_assurance.frameworks import FrameworkRegister
from cdos.ai_assurance.workspace import AIAssuranceReader
from cdos.api.errors import CDOSAPIError, ErrorResponse
from cdos.audit.service import (
    AuditedAuthorizationDenied,
    AuditedOperationFailed,
    AuditService,
    AuditUnavailable,
)
from cdos.cases.service import CaseService
from cdos.catalog import Catalog
from cdos.compliance.export import ComplianceExportService
from cdos.detection.coverage import TenantAttackAssurance
from cdos.detection.usecases import UseCaseLibrary
from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.evidence.models import EvidenceRef, SealedEvidence
from cdos.evidence.service import EvidenceService
from cdos.findings.generator import FindingScope
from cdos.findings.models import FindingView
from cdos.graph.service import GraphService
from cdos.health.reader import SealedHealth
from cdos.intel.views import IndicatorView, MatchView
from cdos.inventory.models import OwnerHistoryEntry, SourceFilter, SourcePage, SourceRecord
from cdos.jobs.models import JobRecord
from cdos.knowledge.attack import AttackKnowledge
from cdos.knowledge.controls import ControlCatalog, ControlFramework
from cdos.metrics import MetricsInputs
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 50
CURSOR_PATTERN = r"^[A-Za-z0-9_-]{1,256}$"
KNOWLEDGE_RESOURCE_TYPE = "workspace_knowledge"
AGENT_RESOURCE_TYPE = "agent_definition"
_CURSOR_PREFIX = "v1:"
_CURSOR_KEY = re.compile(r"^[A-Za-z0-9._:@()-]{1,200}$")

# Stable error codes this package can return (in addition to the identity_* codes).
ERROR_CODES = frozenset(
    {
        "authorization_denied",
        "not_found",
        "invalid_request",
        "invalid_filter",
        "invalid_cursor",
        "invalid_page_size",
        "audit_unavailable",
        "operation_failed",
        "service_unavailable",
        "evidence_link_rejected",
    }
)
ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    status: {"model": ErrorResponse} for status in (401, 403, 404, 422, 503)
}
EXPORT_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 503)
}

Limit = Annotated[
    int, Query(ge=1, le=MAX_PAGE_SIZE, description="Page size, 1 to 100 (default 50).")
]
Cursor = Annotated[
    str | None,
    Query(
        pattern=CURSOR_PATTERN,
        max_length=256,
        description="Opaque next_cursor value from the previous page.",
    ),
]


class Page[ItemT](BaseModel):
    model_config = ConfigDict(frozen=True)

    items: list[ItemT]
    limit: int
    next_cursor: str | None = None


# -- service seams (structural, so the concrete services stay the source of policy/audit) -----


class SourceReader(Protocol):
    def get(self, principal: PrincipalContext, source_id: UUID) -> SourceRecord: ...

    def list(
        self,
        principal: PrincipalContext,
        *,
        limit: int = 50,
        after: UUID | None = None,
        filters: SourceFilter | None = None,
    ) -> SourcePage: ...

    def owner_history(
        self, principal: PrincipalContext, source_id: UUID
    ) -> tuple[OwnerHistoryEntry, ...]: ...


class EvidenceReader(Protocol):
    def read(self, principal: PrincipalContext, ref: EvidenceRef) -> SealedEvidence: ...


class MetricsReader(Protocol):
    def inputs_for(self, tenant_id: UUID) -> MetricsInputs | None: ...


class AssuranceReader(Protocol):
    def for_tenant(self, tenant_id: UUID) -> TenantAttackAssurance | None: ...


class JobReader(Protocol):
    def get(self, principal: PrincipalContext, job_id: UUID) -> JobRecord: ...


class FindingReader(Protocol):
    def list_findings(
        self, principal: PrincipalContext, tenant_id: UUID, scope: FindingScope | None = None
    ) -> tuple[FindingView, ...]: ...


class HealthReader(Protocol):
    def latest(self, tenant_id: UUID) -> dict[UUID, SealedHealth]: ...


class IntelReader(Protocol):
    """ENG-041 tenant-scoped reads; the tenant comes from the principal and RLS enforces it."""

    def indicators(self, tenant_id: UUID) -> Sequence[IndicatorView]: ...

    def matches(self, tenant_id: UUID, match_id: UUID | None) -> Sequence[MatchView]: ...


@dataclass(frozen=True)
class WorkspaceServices:
    """Server-configured read services. A missing service answers ``service_unavailable``."""

    inventory: SourceReader | None = None
    evidence: EvidenceReader | None = None
    jobs: JobReader | None = None
    catalog: Catalog | None = None
    attack: AttackKnowledge | None = None
    use_cases: UseCaseLibrary | None = None
    control_catalogs: Mapping[ControlFramework, ControlCatalog] | None = None
    agents: AgentRegistry | None = None
    compliance_export: ComplianceExportService | None = None
    coverage: AssuranceReader | None = None
    findings: FindingReader | None = None
    health: HealthReader | None = None
    ai_frameworks: FrameworkRegister | None = None
    ai_assurance: AIAssuranceReader | None = None
    graph: GraphService | None = None
    # ENG-036b: case reads/writes and the evidence service that seals case exports.
    cases: CaseService | None = None
    case_evidence: EvidenceService | None = None
    intel: IntelReader | None = None
    metrics: MetricsReader | None = None


# -- fixed errors ---------------------------------------------------------------------------


def api_error(request_id: str, status_code: int, code: str, message: str) -> CDOSAPIError:
    return CDOSAPIError(status_code=status_code, code=code, message=message, request_id=request_id)


def not_found(request_id: str) -> CDOSAPIError:
    return api_error(request_id, 404, "not_found", "The resource was not found.")


def denied(request_id: str) -> CDOSAPIError:
    return api_error(request_id, 403, "authorization_denied", "Operation denied.")


def audit_unavailable(request_id: str) -> CDOSAPIError:
    return api_error(request_id, 503, "audit_unavailable", "Protected audit is unavailable.")


def operation_failed(request_id: str) -> CDOSAPIError:
    return api_error(request_id, 503, "operation_failed", "Protected operation failed.")


def service_unavailable(request_id: str) -> CDOSAPIError:
    return api_error(request_id, 503, "service_unavailable", "The service is unavailable.")


def invalid_filter(request_id: str) -> CDOSAPIError:
    return api_error(request_id, 422, "invalid_filter", "The filter is not supported.")


def invalid_cursor(request_id: str) -> CDOSAPIError:
    return api_error(request_id, 422, "invalid_cursor", "The pagination cursor is invalid.")


# -- cursors and in-memory pages --------------------------------------------------------------


def encode_cursor(key: str) -> str:
    raw = (_CURSOR_PREFIX + key).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: str | None, request_id: str) -> str | None:
    """Return the position key; the cursor is a position only and never carries scope."""
    if cursor is None:
        return None
    try:
        text = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        raise invalid_cursor(request_id) from None
    key = text.removeprefix(_CURSOR_PREFIX)
    if not text.startswith(_CURSOR_PREFIX) or not _CURSOR_KEY.fullmatch(key):
        raise invalid_cursor(request_id)
    return key


def uuid_cursor(cursor: str | None, request_id: str) -> UUID | None:
    key = decode_cursor(cursor, request_id)
    if key is None:
        return None
    try:
        return UUID(key)
    except ValueError:
        raise invalid_cursor(request_id) from None


def page_items[T](
    items: Iterable[T], *, key: Callable[[T], str], after: str | None, limit: int
) -> tuple[list[T], str | None]:
    ordered = sorted(items, key=key)
    if after is not None:
        ordered = [item for item in ordered if key(item) > after]
    chunk = ordered[:limit]
    next_cursor = encode_cursor(key(chunk[-1])) if len(ordered) > limit else None
    return chunk, next_cursor


class _Missing(LookupError):
    """Raised inside an audited read for an absent item; answered as ``not_found``."""


def missing() -> _Missing:
    return _Missing()


@dataclass(frozen=True)
class RouteContext:
    principal: Callable[..., PrincipalContext]
    audit: AuditService | None
    validator: PrincipalValidator | None
    services: WorkspaceServices

    def query_guard(self, *filters: str) -> Callable[..., None]:
        """Reject unknown or repeated query parameters (allowlist; no free-form query strings)."""
        allowed = frozenset(filters) | {"limit", "cursor"}
        principal_dependency = self.principal

        def guard(
            request: Request,
            principal: Annotated[PrincipalContext, Depends(principal_dependency)],
        ) -> None:
            seen: set[str] = set()
            for name, _ in request.query_params.multi_items():
                if name not in allowed or name in seen:
                    raise invalid_filter(principal.request_id)
                seen.add(name)

        return guard

    def require[S](self, service: S | None, principal: PrincipalContext) -> S:
        if service is None:
            raise service_unavailable(principal.request_id)
        return service

    def audited_read[T](
        self,
        principal: PrincipalContext,
        *,
        resource_type: str,
        operation: Operation,
        work: Callable[[], T],
        resource_id: str | None = None,
        rejected: tuple[type[Exception], ...] = (),
    ) -> T:
        """Policy + protected audit around a side-effect-free read.

        The audited resource defaults to the caller's own tenant scope; ``missing()`` becomes
        not_found and an exception of a ``rejected`` type becomes evidence_link_rejected (409),
        both after the failed outcome is audited.
        """
        if self.audit is None:
            raise audit_unavailable(principal.request_id)
        request = PolicyRequest(
            principal=principal,
            resource=TenantResource(
                tenant_id=principal.tenant_id,
                resource_id=resource_id or principal.tenant_id,
                resource_type=resource_type,
            ),
            operation=operation,
        )
        try:
            return self.audit.execute_read(
                request,
                validator=self.validator,
                operation=work,
                passthrough=(_Missing, *rejected),
            )
        except _Missing:
            raise not_found(principal.request_id) from None
        except rejected:
            raise api_error(
                principal.request_id,
                409,
                "evidence_link_rejected",
                "Linked evidence did not verify.",
            ) from None
        except AuditedAuthorizationDenied:
            raise denied(principal.request_id) from None
        except AuditUnavailable:
            raise audit_unavailable(principal.request_id) from None
        except AuditedOperationFailed:
            raise operation_failed(principal.request_id) from None
