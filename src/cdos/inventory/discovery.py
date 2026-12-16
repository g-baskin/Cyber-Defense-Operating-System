"""Bounded offline discovery: a closed, enumerated list of synthetic candidates.

There is no network access, file path, glob or caller-supplied candidate. Adding a fixture is a
reviewed source change to this module.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType

from pydantic import BaseModel, ConfigDict

from cdos.connectors.capabilities import Identifier, SourceFormat
from cdos.inventory.models import (
    DisplayName,
    EnvironmentLabel,
    InventoryError,
    InventoryErrorCode,
    ProfileId,
)

MAX_FIXTURE_CANDIDATES = 50
SYNTHETIC_CONNECTOR = "synthetic-fixture-network"
SYNTHETIC_PROFILE = "synthetic-firewall.network-traffic"


class DiscoveryFixture(StrEnum):
    SYNTHETIC_NETWORK_V1 = "synthetic-network-v1"


class DiscoveryCandidate(BaseModel):
    """Synthetic candidate metadata only; no endpoint, credential or event content."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    discovery_key: Identifier
    display_name: DisplayName
    connector_id: Identifier
    profile_id: ProfileId
    environment: EnvironmentLabel
    source_format: SourceFormat
    identity_known: bool = True


def _candidate(
    key: str,
    name: str,
    environment: str,
    *,
    profile_id: str = SYNTHETIC_PROFILE,
    identity_known: bool = True,
) -> DiscoveryCandidate:
    return DiscoveryCandidate(
        discovery_key=key,
        display_name=name,
        connector_id=SYNTHETIC_CONNECTOR,
        profile_id=profile_id,
        environment=environment,
        source_format=SourceFormat.JSON,
        identity_known=identity_known,
    )


# F07: same display name with distinct identities, an unknown candidate, an unapproved profile
# and an environment outside the tenant's authorized scope.
_FIXTURES: Mapping[DiscoveryFixture, tuple[DiscoveryCandidate, ...]] = MappingProxyType(
    {
        DiscoveryFixture.SYNTHETIC_NETWORK_V1: (
            _candidate("syn-edge-fw-01-lab-a", "edge-fw-01", "lab-a"),
            _candidate("syn-edge-fw-01-lab-b", "edge-fw-01", "lab-b"),
            _candidate("syn-core-fw-01", "core-fw-01", "lab-a"),
            _candidate("syn-unlabeled-07", "unlabeled-collector-07", "lab-a", identity_known=False),
            _candidate(
                "syn-branch-fw-02",
                "branch-fw-02",
                "lab-a",
                profile_id="synthetic-firewall.unreviewed-traffic",
            ),
            _candidate("syn-prod-fw-09", "prod-fw-09", "production"),
        ),
    }
)


def candidates_for(fixture: str) -> tuple[DiscoveryCandidate, ...]:
    try:
        parsed = DiscoveryFixture(fixture)
    except ValueError:
        raise InventoryError(InventoryErrorCode.FIXTURE_UNKNOWN) from None
    candidates = _FIXTURES[parsed]
    if len(candidates) > MAX_FIXTURE_CANDIDATES:
        raise InventoryError(InventoryErrorCode.FIXTURE_UNKNOWN)
    return candidates
