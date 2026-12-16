"""ENG-009 synthetic two-tenant and identity harness (test-only; not shipped in the wheel).

Trace: ENG-009; V15, S01, S02, S03, S12. Synthetic data only.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .clock import REFERENCE_CLOCK, REFERENCE_INSTANT, FixedClock
from .identities import (
    DEFAULT_PURPOSE,
    IdentityHarness,
    PrincipalSpec,
    PrincipalState,
    build_identity_harness,
    generate_credential,
)
from .manifests import (
    FIXTURES_ROOT,
    FixtureAccessDenied,
    FixtureCatalog,
    FixtureManifest,
    FixtureManifestError,
    LoadedFixture,
)
from .tenants import TENANT_A, TENANT_B, TENANTS, SyntheticTenant


@dataclass(frozen=True)
class SyntheticHarness:
    clock: FixedClock
    identity: IdentityHarness
    catalog: FixtureCatalog

    @property
    def tenant_a(self) -> SyntheticTenant:
        return TENANT_A

    @property
    def tenant_b(self) -> SyntheticTenant:
        return TENANT_B

    def snapshot(self) -> dict[str, Any]:
        """Canonical, credential-free view used to prove determinism."""

        return {
            "reference_clock": self.clock.now().isoformat(),
            "tenants": [
                {"key": t.key, "tenant_id": t.tenant_ref, "slug": t.slug, "domain": t.domain}
                for _, t in sorted(TENANTS.items())
            ],
            "principals": self.identity.snapshot(),
            "fixtures": {
                fixture_id: {
                    "manifest": item.manifest.model_dump(mode="json"),
                    "records": list(item.records),
                    "expected": dict(item.expected),
                }
                for fixture_id, item in sorted(self.catalog.fixtures.items())
            },
            "design_only": list(self.catalog.design_only),
        }


def build_harness(
    clock: FixedClock = REFERENCE_CLOCK,
    *,
    credential_factory: Callable[[str], str] = generate_credential,
) -> SyntheticHarness:
    return SyntheticHarness(
        clock=clock,
        identity=build_identity_harness(clock=clock, credential_factory=credential_factory),
        catalog=FixtureCatalog.load(FIXTURES_ROOT),
    )


__all__ = [
    "DEFAULT_PURPOSE",
    "FIXTURES_ROOT",
    "REFERENCE_CLOCK",
    "REFERENCE_INSTANT",
    "TENANT_A",
    "TENANT_B",
    "TENANTS",
    "FixedClock",
    "FixtureAccessDenied",
    "FixtureCatalog",
    "FixtureManifest",
    "FixtureManifestError",
    "IdentityHarness",
    "LoadedFixture",
    "PrincipalSpec",
    "PrincipalState",
    "SyntheticHarness",
    "SyntheticTenant",
    "build_harness",
    "build_identity_harness",
]
