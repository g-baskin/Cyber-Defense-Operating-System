"""Assess synthetic AI gateway records: guard, normalize, reconcile (ENG-031; V18, A02-A07).

Order is fixed: (1) the content guard rejects records carrying prompt/response/reasoning/secret
keys before anything else reads them; (2) the approved catalog mapping normalizes the record to
OCSF API Activity with the ``ai_operation`` profile, quarantining native defects; (3) the
tenant's AI inventory view reconciles identity and approval semantics. An unknown agent is an
unresolved risk, quarantined for review: it is neither approved nor proven malicious.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import StrEnum
from typing import Any, Final
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from cdos.ai_telemetry.guard import prohibited_paths
from cdos.ai_telemetry.inventory import AIInventoryView, model_key
from cdos.catalog import Catalog
from cdos.normalize import normalize_record

AI_PROFILE_ID: Final = "synthetic-ai-gateway.agent-activity"
AI_MAPPING_ID: Final = "synthetic-ai-gateway.agent-activity.ocsf-api-activity"
AI_PRODUCT_VERSION: Final = "2026.1"
AI_EDITION: Final = "standard"
MAX_RECORDS: Final = 1_000


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AIRecordStatus(StrEnum):
    ACCEPTED = "accepted"
    QUARANTINED = "quarantined"
    REJECTED = "rejected"


class AIRecordReason(StrEnum):
    PROHIBITED_CONTENT = "prohibited_content"
    NORMALIZATION_QUARANTINED = "normalization_quarantined"
    UNKNOWN_AGENT = "unknown_agent"
    AGENT_VERSION_MISMATCH = "agent_version_mismatch"
    MISSING_APPROVAL_REFERENCE = "missing_approval_reference"


class InventoryGap(StrEnum):
    """Accepted-record observations the inventory does not explain; evidence-backed gaps."""

    MODEL_NOT_INVENTORIED = "model_not_inventoried"
    TOOL_NOT_IN_AGENT_SCOPE = "tool_not_in_agent_scope"
    TOOL_VERSION_NOT_APPROVED = "tool_version_not_approved"
    MEMORY_STORE_NOT_INVENTORIED = "memory_store_not_inventoried"


class AIObservation(_Frozen):
    """Identifiers only; no content. Present once a record normalized without native defects."""

    agent_id: str
    agent_version: str
    model: str | None = None
    tool_id: str | None = None
    tool_version: str | None = None
    tool_decision: str | None = None
    approval_required: bool
    approval_ref: str | None = None
    memory_store: str | None = None
    memory_access: str


class AIRecordResult(_Frozen):
    tenant_id: UUID
    index: int
    record_id: str | None
    status: AIRecordStatus
    reasons: tuple[AIRecordReason, ...] = ()
    prohibited_paths: tuple[str, ...] = ()
    normalization_issues: tuple[str, ...] = ()
    observation: AIObservation | None = None
    inventory_gaps: tuple[InventoryGap, ...] = ()
    ocsf_event: dict[str, Any] | None = None
    mapping_digest: str | None = None


def _get(record: Mapping[str, Any], path: str) -> Any:
    current: Any = record
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _text(record: Mapping[str, Any], path: str) -> str | None:
    value = _get(record, path)
    return value if isinstance(value, str) else None


def _record_id(record: object) -> str | None:
    if isinstance(record, Mapping):
        value = record.get("record_id")
        if isinstance(value, str) and 0 < len(value) <= 100:
            return value
    return None


def _observe(record: Mapping[str, Any]) -> AIObservation:
    model_id, model_version = _text(record, "model.id"), _text(record, "model.version")
    return AIObservation(
        agent_id=_text(record, "agent.id") or "",
        agent_version=_text(record, "agent.version") or "",
        model=model_key(model_id, model_version) if model_id and model_version else None,
        tool_id=_text(record, "tool.id"),
        tool_version=_text(record, "tool.version"),
        tool_decision=_text(record, "tool.decision"),
        approval_required=_get(record, "approval.required") is True,
        approval_ref=_text(record, "approval.id"),
        memory_store=_text(record, "memory.store_id"),
        memory_access=_text(record, "memory.access") or "none",
    )


def assess_ai_record(
    record: object,
    index: int,
    *,
    view: AIInventoryView,
    catalog: Catalog,
    mapping_revision: int = 1,
) -> AIRecordResult:
    base: dict[str, Any] = {
        "tenant_id": view.tenant_id,
        "index": index,
        "record_id": _record_id(record),
    }
    paths = prohibited_paths(record)
    if paths:
        return AIRecordResult(
            **base,
            status=AIRecordStatus.REJECTED,
            reasons=(AIRecordReason.PROHIBITED_CONTENT,),
            prohibited_paths=paths,
        )
    event = normalize_record(
        record,
        catalog=catalog,
        mapping_id=AI_MAPPING_ID,
        mapping_revision=mapping_revision,
        product_version=AI_PRODUCT_VERSION,
        edition=AI_EDITION,
    )
    digest = event.mapping.mapping_digest
    if event.status != "accepted" or not isinstance(record, Mapping):
        issues = tuple(f"{i.reason.value}:{i.native_path or '-'}" for i in event.quarantine)
        return AIRecordResult(
            **base,
            status=AIRecordStatus.QUARANTINED,
            reasons=(AIRecordReason.NORMALIZATION_QUARANTINED,),
            normalization_issues=issues,
            mapping_digest=digest,
        )
    seen = _observe(record)
    reasons: list[AIRecordReason] = []
    expected_version = view.agents.get(seen.agent_id)
    if expected_version is None:
        reasons.append(AIRecordReason.UNKNOWN_AGENT)
    elif expected_version != seen.agent_version:
        reasons.append(AIRecordReason.AGENT_VERSION_MISMATCH)
    gated = seen.approval_required or (seen.tool_id in view.gated_tools)
    if seen.tool_decision == "allowed_contract_only" and gated and seen.approval_ref is None:
        reasons.append(AIRecordReason.MISSING_APPROVAL_REFERENCE)
    gaps: list[InventoryGap] = []
    if seen.model is not None and seen.model not in view.models:
        gaps.append(InventoryGap.MODEL_NOT_INVENTORIED)
    if seen.tool_id is not None and expected_version is not None:
        # Reconcile against the acting agent's own approved scope, never the tenant-wide union.
        approved_tool_version = view.agent_tools.get(seen.agent_id, {}).get(seen.tool_id)
        if approved_tool_version is None:
            gaps.append(InventoryGap.TOOL_NOT_IN_AGENT_SCOPE)
        elif seen.tool_version != approved_tool_version:
            gaps.append(InventoryGap.TOOL_VERSION_NOT_APPROVED)
    if seen.memory_store is not None and seen.memory_store not in view.memory_stores:
        gaps.append(InventoryGap.MEMORY_STORE_NOT_INVENTORIED)
    return AIRecordResult(
        **base,
        status=AIRecordStatus.QUARANTINED if reasons else AIRecordStatus.ACCEPTED,
        reasons=tuple(sorted(reasons)),
        observation=seen,
        inventory_gaps=tuple(sorted(gaps)),
        ocsf_event=None if reasons else event.ocsf_event,
        mapping_digest=digest,
    )


def assess_ai_records(
    records: Iterable[object],
    *,
    view: AIInventoryView,
    catalog: Catalog,
    mapping_revision: int = 1,
) -> tuple[AIRecordResult, ...]:
    items = list(records)
    if len(items) > MAX_RECORDS:
        raise ValueError("too many records for one assessment")
    return tuple(
        assess_ai_record(
            record, index, view=view, catalog=catalog, mapping_revision=mapping_revision
        )
        for index, record in enumerate(items)
    )
