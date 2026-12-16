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


# /api/v1/health/sources and /api/v1/findings are implemented (ENG-023d); coverage stays reserved.
RESERVED_ENDPOINTS: tuple[ExtensionPoint, ...] = (
    ExtensionPoint(
        "/api/v1/coverage", "ENG-038", "ATT&CK coverage and detection applicability matrix"
    ),
)
