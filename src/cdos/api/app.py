from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict

from cdos import __version__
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


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()
    app = FastAPI(
        title="Cyber Defense Operating System",
        version=__version__,
        description="Synthetic evaluation foundation; not production ready.",
    )

    @app.get("/health/live", response_model=HealthResponse, tags=["health"])
    def liveness() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get("/health/ready", response_model=HealthResponse, tags=["health"])
    def readiness() -> HealthResponse:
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

    return app


app = create_app()


def run() -> None:
    import uvicorn

    uvicorn.run("cdos.api.app:app", host="127.0.0.1", port=8080, reload=False)
