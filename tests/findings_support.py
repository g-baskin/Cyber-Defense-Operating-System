"""Shared ENG-015 test builders (synthetic only)."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from health_support import (
    MAPPING_ID,
    WINDOW,
    f05_records,
    normalize,
    promoted,
    result,
    source,
)

from cdos.catalog import ReviewStatus
from cdos.connectors.results import QueryState
from cdos.findings.generator import FindingScope
from cdos.health import HealthAssessment, assess_source_health
from cdos.inventory.models import OwnerStatus, SourceRecord

CATALOG, PROFILE, MAPPING = promoted()
MAPPING_STATUS: dict[tuple[str, int], ReviewStatus] = {
    (MAPPING_ID, MAPPING.revision): ReviewStatus.APPROVED
}
OWNER = UUID("00000000-0000-4000-8000-0000000015a1")
SRC1 = "00000000-0000-4000-8000-0000000015f1"
SRC2 = "00000000-0000-4000-8000-0000000015f2"


def src(tenant: UUID, sid: str = SRC1, *, assigned: bool = False) -> SourceRecord:
    record = source(sid, tenant=tenant)
    if assigned:
        record = record.model_copy(update={"owner_status": OwnerStatus.ASSIGNED, "owner_id": OWNER})
    return record


def assess(
    record: SourceRecord, state: QueryState, natives: list[Any] | None = None
) -> HealthAssessment:
    events = normalize(natives, MAPPING, CATALOG) if natives else ()
    rows = len(natives) if natives else 0
    return assess_source_health(
        source=record,
        window=WINDOW,
        profile=PROFILE,
        profile_status=CATALOG.status_of("profile", PROFILE.profile_id, PROFILE.revision),
        profile_lookup_complete=True,
        mapping=MAPPING,
        binding_present=True,
        result=result(record, state, rows),
        result_ref="evidence:query-f05",
        events=events,
    )


def scope(tenant: UUID) -> FindingScope:
    return FindingScope(tenant_id=tenant, window=WINDOW)


__all__ = ["WINDOW", "f05_records"]
