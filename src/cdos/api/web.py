"""Serve the built web workspace (``web/dist``) from the API process.

Registered only when the build directory exists. Paths under ``/api`` and ``/health`` never
fall back to the single-page application: unknown API paths keep a JSON 404. Files are served
only from inside the build directory; traversal and symlinks out of it are refused.
"""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from cdos.api.errors import ErrorBody, ErrorResponse

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'; "
    "frame-ancestors 'none'"
)
_RESERVED_PREFIXES = ("api", "health", "docs", "redoc", "openapi.json")
_SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


def _is_reserved(path: str) -> bool:
    first = path.split("/", 1)[0]
    return first in _RESERVED_PREFIXES


def _not_found(request: Request) -> JSONResponse:
    body = ErrorResponse(
        error=ErrorBody(
            code="not_found",
            message="The requested resource was not found.",
            request_id=request.state.request_id,
        )
    )
    return JSONResponse(status_code=404, content=body.model_dump(mode="json"))


def _contained_file(root: Path, candidate: Path) -> Path | None:
    """Resolve ``candidate`` and return it only if it is a regular file inside ``root``."""
    resolved = candidate.resolve()
    if resolved.is_relative_to(root) and resolved.is_file():
        return resolved
    return None


def register_web_ui(app: FastAPI, dist: Path) -> bool:
    """Attach the workspace if ``dist/index.html`` exists; return whether it was attached."""
    root = dist.resolve()
    index_path = root / "index.html"
    if _contained_file(root, index_path) is None:
        return False

    @app.get("/{path:path}", include_in_schema=False)
    def web_ui(path: str, request: Request) -> Response:
        if _is_reserved(path):
            return _not_found(request)
        if path:
            candidate = _contained_file(root, root / path)
            if candidate is not None:
                return FileResponse(candidate, headers=_SECURITY_HEADERS)
            # A missing asset is a 404, not the application shell.
            if "." in path.rsplit("/", 1)[-1]:
                return _not_found(request)
        # Re-checked per request: the index may be replaced by a symlink after startup.
        index = _contained_file(root, index_path)
        if index is None:
            return _not_found(request)
        return FileResponse(index, headers={**_SECURITY_HEADERS, "Cache-Control": "no-store"})

    return True
