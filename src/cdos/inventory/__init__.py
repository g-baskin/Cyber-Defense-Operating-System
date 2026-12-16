"""Catalog-first, tenant-scoped source inventory (ENG-011)."""

from cdos.inventory.discovery import DiscoveryCandidate, DiscoveryFixture, candidates_for
from cdos.inventory.models import (
    DiscoveryReport,
    Eligibility,
    EligibilityReason,
    InventoryError,
    InventoryErrorCode,
    InventoryScope,
    OwnerHistoryEntry,
    OwnerRecord,
    OwnerStatus,
    ProfileBinding,
    QueryInventoryResult,
    Resolution,
    SkippedCandidate,
    SourceDeclaration,
    SourcePage,
    SourceRecord,
)
from cdos.inventory.service import SourceInventoryService

__all__ = [
    "DiscoveryCandidate",
    "DiscoveryFixture",
    "DiscoveryReport",
    "Eligibility",
    "EligibilityReason",
    "InventoryError",
    "InventoryErrorCode",
    "InventoryScope",
    "OwnerHistoryEntry",
    "OwnerRecord",
    "OwnerStatus",
    "ProfileBinding",
    "QueryInventoryResult",
    "Resolution",
    "SkippedCandidate",
    "SourceDeclaration",
    "SourceInventoryService",
    "SourcePage",
    "SourceRecord",
    "candidates_for",
]
