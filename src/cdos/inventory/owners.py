"""ENG-021 source owner view (V11): sources joined to current owners and append-only history.

Pure and read-only: callers supply records already read under the caller's tenant scope (for
example through ``SourceInventoryService``); this module re-checks tenant binding and decides,
with the deny-default policy engine, whether owner history is visible. Unassigned is explicit,
a dangling owner reference is reported as unresolved, and withheld history is ``None`` rather
than an empty tuple so it can never be read as "no changes".
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.inventory.models import (
    OwnerAction,
    OwnerHistoryEntry,
    OwnerRecord,
    OwnerStatus,
    SourceRecord,
)
from cdos.policy.engine import Operation, PolicyRequest, constraints_for, evaluate

SOURCE_RESOURCE_TYPE = "source"
OWNER_HISTORY_RESOURCE_TYPE = "source_owner_history"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class OwnerViewErrorCode(StrEnum):
    PRINCIPAL_EXPIRED = "principal_expired"
    SOURCE_READ_DENIED = "source_read_denied"
    CROSS_TENANT_INPUT = "cross_tenant_input"
    HISTORY_INCONSISTENT = "history_inconsistent"


class OwnerViewError(ValueError):
    """Fixed code only; never echoes identifiers from another tenant."""

    def __init__(self, code: OwnerViewErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


class OwnerState(StrEnum):
    ASSIGNED = "assigned"
    UNASSIGNED = "unassigned"
    UNRESOLVED = "owner_unresolved"
    """The source names an owner that is not in the supplied owner records."""


class HistoryVisibility(StrEnum):
    VISIBLE = "visible"
    WITHHELD = "withheld"
    NOT_LOADED = "not_loaded"
    """Permitted, but the caller supplied no history for this source: unknown, not empty."""


class OwnerReference(_Frozen):
    """Owner input for health and findings (consumed by ENG-015); unassigned is explicit."""

    status: OwnerStatus
    owner_id: UUID | None
    owner_ref: str | None
    source_ref: str

    @classmethod
    def from_source(cls, source: SourceRecord) -> OwnerReference:
        return cls(
            status=source.owner_status,
            owner_id=source.owner_id,
            owner_ref=f"inventory:owner:{source.owner_id}" if source.owner_id else None,
            source_ref=f"inventory:source:{source.source_id}:v{source.row_version}",
        )


class SourceOwner(_Frozen):
    source_id: UUID
    display_name: str
    profile_id: str
    profile_revision: int
    state: OwnerState
    owner: OwnerReference
    owner_label: str | None
    history_visibility: HistoryVisibility
    history: tuple[OwnerHistoryEntry, ...] | None
    history_agrees: bool | None
    """Whether the latest history entry matches the current owner; None when withheld or not
    loaded (unknown), never inferred from missing input."""


class OwnerView(_Frozen):
    tenant_id: UUID
    history_visibility: HistoryVisibility
    items: tuple[SourceOwner, ...]
    assigned: int
    unassigned: int
    unresolved: int


def _allowed(principal: PrincipalContext, operation: Operation, resource_type: str) -> bool:
    request = PolicyRequest(
        principal=principal,
        operation=operation,
        resource=TenantResource(
            tenant_id=principal.tenant_id,
            resource_id=principal.tenant_id,
            resource_type=resource_type,
        ),
    )
    return evaluate(request, constraints_for(principal), decision_id="owner-view").allowed


def _checked_history(
    source: SourceRecord, entries: Sequence[OwnerHistoryEntry]
) -> tuple[OwnerHistoryEntry, ...]:
    ordered = tuple(sorted(entries, key=lambda e: e.sequence))
    for position, entry in enumerate(ordered, start=1):
        if entry.tenant_id != source.tenant_id:
            raise OwnerViewError(OwnerViewErrorCode.CROSS_TENANT_INPUT)
        if entry.source_id != source.source_id or entry.sequence != position:
            raise OwnerViewError(OwnerViewErrorCode.HISTORY_INCONSISTENT)
    return ordered


def _agrees(source: SourceRecord, history: tuple[OwnerHistoryEntry, ...]) -> bool:
    if not history:
        return source.owner_status is OwnerStatus.UNASSIGNED
    last = history[-1]
    if last.action is OwnerAction.UNASSIGNED:
        return source.owner_status is OwnerStatus.UNASSIGNED
    return source.owner_id == last.owner_id


def build_owner_view(
    principal: PrincipalContext,
    *,
    now: datetime,
    sources: Sequence[SourceRecord],
    owners: Sequence[OwnerRecord],
    history: Mapping[UUID, Sequence[OwnerHistoryEntry]] | None = None,
) -> OwnerView:
    """Join sources to owners for the principal's tenant; history only for permitted roles."""
    if principal.is_expired(now):
        raise OwnerViewError(OwnerViewErrorCode.PRINCIPAL_EXPIRED)
    if not _allowed(principal, Operation.LIST, SOURCE_RESOURCE_TYPE):
        raise OwnerViewError(OwnerViewErrorCode.SOURCE_READ_DENIED)
    tenant = UUID(principal.tenant_id)
    if any(s.tenant_id != tenant for s in sources) or any(o.tenant_id != tenant for o in owners):
        raise OwnerViewError(OwnerViewErrorCode.CROSS_TENANT_INPUT)
    visible = _allowed(principal, Operation.READ, OWNER_HISTORY_RESOURCE_TYPE)
    visibility = HistoryVisibility.VISIBLE if visible else HistoryVisibility.WITHHELD
    labels = {owner.owner_id: owner.owner_label for owner in owners}
    items: list[SourceOwner] = []
    for source in sorted(sources, key=lambda s: str(s.source_id)):
        if source.owner_id is None:
            state = OwnerState.UNASSIGNED
        elif source.owner_id in labels:
            state = OwnerState.ASSIGNED
        else:
            state = OwnerState.UNRESOLVED
        entries: tuple[OwnerHistoryEntry, ...] | None = None
        agrees: bool | None = None
        item_visibility = visibility
        if visible:
            supplied = None if history is None else history.get(source.source_id)
            if supplied is None:
                # An explicit empty sequence means "loaded, no changes"; absence means unknown.
                item_visibility = HistoryVisibility.NOT_LOADED
            else:
                entries = _checked_history(source, supplied)
                agrees = _agrees(source, entries)
        items.append(
            SourceOwner(
                source_id=source.source_id,
                display_name=source.display_name,
                profile_id=source.profile_id,
                profile_revision=source.profile_revision,
                state=state,
                owner=OwnerReference.from_source(source),
                owner_label=labels.get(source.owner_id) if source.owner_id else None,
                history_visibility=item_visibility,
                history=entries,
                history_agrees=agrees,
            )
        )
    return OwnerView(
        tenant_id=tenant,
        history_visibility=visibility,
        items=tuple(items),
        assigned=sum(i.state is OwnerState.ASSIGNED for i in items),
        unassigned=sum(i.state is OwnerState.UNASSIGNED for i in items),
        unresolved=sum(i.state is OwnerState.UNRESOLVED for i in items),
    )
