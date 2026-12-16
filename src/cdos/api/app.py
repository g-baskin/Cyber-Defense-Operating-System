from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict
from starlette.middleware.base import RequestResponseEndpoint

from cdos import __version__
from cdos.api.errors import CDOSAPIError, ErrorBody, ErrorResponse
from cdos.api.routes import WorkspaceServices, build_workspace_router
from cdos.api.web import register_web_ui
from cdos.audit.service import (
    AuditedAuthorizationDenied,
    AuditedOperationFailed,
    AuditService,
    AuditUnavailable,
)
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.identity.development import (
    DevelopmentIdentityProvider,
    IdentityError,
    IdentityErrorCode,
)
from cdos.policy.engine import Operation, PolicyRequest
from cdos.settings import Settings, get_settings


class HealthResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: str


class CapabilityResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    version: str
    mode: str
    external_model_enabled: bool
    source_write_enabled: bool
    live_connectors_enabled: bool


class WhoAmIResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    actor_id: str
    tenant_id: str
    roles: frozenset[Role]
    purpose: str
    request_id: str
    expires_at: AwareDatetime


def utc_now() -> datetime:
    return datetime.now(UTC)


def _identity_status(code: IdentityErrorCode) -> int:
    if code is IdentityErrorCode.IDENTITY_UNAVAILABLE:
        return 503
    if code is IdentityErrorCode.PURPOSE_NOT_ALLOWED:
        return 403
    return 401


def _validation_code(errors: Sequence[Any]) -> str:
    """Stable code for a rejected request; query-only problems get a specific code."""
    locations = [tuple(error.get("loc", ())) for error in errors if isinstance(error, dict)]
    if not locations or not all(len(loc) >= 2 and loc[0] == "query" for loc in locations):
        return "invalid_request"
    names = {loc[1] for loc in locations}
    if names == {"limit"}:
        return "invalid_page_size"
    if names == {"cursor"}:
        return "invalid_cursor"
    return "invalid_filter"


def create_app(
    settings: Settings | None = None,
    *,
    identity_provider: DevelopmentIdentityProvider | None = None,
    audit_service: AuditService | None = None,
    clock: Callable[[], datetime] = utc_now,
    workspace: WorkspaceServices | None = None,
) -> FastAPI:
    resolved = settings or get_settings()
    if resolved.mode != "evaluation" and identity_provider is not None:
        raise RuntimeError("development identity cannot be attached outside evaluation mode")
    app = FastAPI(
        title="Cyber Defense Operating System",
        version=__version__,
        description="Synthetic evaluation foundation; not production ready.",
    )

    @app.middleware("http")
    async def assign_request_id(request: Request, call_next: RequestResponseEndpoint) -> Response:
        request.state.request_id = str(uuid4())
        response = await call_next(request)
        # API responses are JSON data only: never sniffed as HTML and never cached.
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(CDOSAPIError)
    async def api_error_handler(_request: Request, error: CDOSAPIError) -> JSONResponse:
        response = ErrorResponse(
            error=ErrorBody(
                code=error.code,
                message=error.message,
                request_id=error.request_id,
            )
        )
        return JSONResponse(status_code=error.status_code, content=response.model_dump(mode="json"))

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, error: RequestValidationError
    ) -> JSONResponse:
        response = ErrorResponse(
            error=ErrorBody(
                code=_validation_code(error.errors()),
                message="The request contract is invalid.",
                request_id=request.state.request_id,
            )
        )
        return JSONResponse(status_code=422, content=response.model_dump(mode="json"))

    def current_principal(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> PrincipalContext:
        request_id = request.state.request_id
        if identity_provider is None:
            raise CDOSAPIError(
                status_code=503,
                code=IdentityErrorCode.IDENTITY_UNAVAILABLE.value,
                message="Identity service is unavailable.",
                request_id=request_id,
            )
        credential: str | None = None
        if authorization:
            scheme, separator, value = authorization.partition(" ")
            if separator and scheme.lower() == "bearer" and value:
                credential = value
            else:
                raise CDOSAPIError(
                    status_code=401,
                    code=IdentityErrorCode.IDENTITY_INVALID.value,
                    message="Authentication failed.",
                    request_id=request_id,
                )
        try:
            return identity_provider.authenticate(
                credential=credential,
                required_purpose="synthetic telemetry assessment",
                request_id=request_id,
                now=clock(),
            )
        except IdentityError as error:
            raise CDOSAPIError(
                status_code=_identity_status(error.code),
                code=error.code.value,
                message=error.safe_message,
                request_id=request_id,
            ) from None

    @app.get("/health/live", response_model=HealthResponse, tags=["health"])
    def liveness() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get("/health/ready", response_model=HealthResponse, tags=["health"])
    def readiness(response: Response) -> HealthResponse:
        if identity_provider is None or audit_service is None or audit_service.degraded:
            response.status_code = 503
            return HealthResponse(status="not_ready")
        return HealthResponse(status="ready")

    @app.get("/api/v1/system/capabilities", response_model=CapabilityResponse, tags=["system"])
    def capabilities() -> CapabilityResponse:
        return CapabilityResponse(
            version=__version__,
            mode=resolved.mode,
            external_model_enabled=resolved.external_model_enabled,
            source_write_enabled=resolved.source_write_enabled,
            live_connectors_enabled=resolved.live_connectors_enabled,
        )

    @app.get(
        "/api/v1/whoami",
        response_model=WhoAmIResponse,
        responses={
            401: {"model": ErrorResponse},
            403: {"model": ErrorResponse},
            503: {"model": ErrorResponse},
        },
        tags=["identity"],
    )
    def whoami(
        principal: Annotated[PrincipalContext, Depends(current_principal)],
    ) -> WhoAmIResponse:
        if audit_service is None:
            raise CDOSAPIError(
                status_code=503,
                code="audit_unavailable",
                message="Protected audit is unavailable.",
                request_id=principal.request_id,
            )
        request = PolicyRequest(
            principal=principal,
            resource=TenantResource(
                tenant_id=principal.tenant_id,
                resource_id=principal.actor_id,
                resource_type="principal",
            ),
            operation=Operation.READ,
        )
        try:
            return audit_service.execute_read(
                request,
                validator=identity_provider,
                operation=lambda: WhoAmIResponse(
                    actor_id=principal.actor_id,
                    tenant_id=principal.tenant_id,
                    roles=principal.roles,
                    purpose=principal.purpose,
                    request_id=principal.request_id,
                    expires_at=principal.expires_at,
                ),
            )
        except AuditedAuthorizationDenied:
            raise CDOSAPIError(
                status_code=403,
                code="authorization_denied",
                message="Operation denied.",
                request_id=principal.request_id,
            ) from None
        except AuditUnavailable:
            raise CDOSAPIError(
                status_code=503,
                code="audit_unavailable",
                message="Protected audit is unavailable.",
                request_id=principal.request_id,
            ) from None
        except AuditedOperationFailed:
            raise CDOSAPIError(
                status_code=503,
                code="operation_failed",
                message="Protected operation failed.",
                request_id=principal.request_id,
            ) from None

    app.include_router(
        build_workspace_router(
            principal=current_principal,
            audit=audit_service,
            validator=identity_provider,
            services=workspace or WorkspaceServices(),
        )
    )
    # Registered last so every API and health route takes precedence over the SPA fallback.
    register_web_ui(app, resolved.web_dist_dir)
    return app


app = create_app()


def run() -> None:
    import uvicorn

    uvicorn.run("cdos.api.app:app", host="127.0.0.1", port=8080, reload=False)
