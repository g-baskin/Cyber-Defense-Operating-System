"""Reserved ENG-023a extension points for workspace views that depend on unmerged packages.

These paths are not mounted. The owning package adds a router built from the same
``RouteContext`` (verified principal, policy, protected audited read, cursor pages and the
query allowlist) and passes it to ``build_workspace_router(extra=...)``.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class ExtensionPoint:
    path: str
    package: str
    purpose: str


RESERVED_ENDPOINTS: tuple[ExtensionPoint, ...] = (
    ExtensionPoint(
        "/api/v1/health/sources", "ENG-014", "Per-source telemetry health and expected/observed"
    ),
    ExtensionPoint(
        "/api/v1/coverage", "ENG-014/ENG-022", "Field health and detection applicability matrix"
    ),
    ExtensionPoint("/api/v1/findings", "ENG-015", "Evidence-backed findings and reports"),
)
