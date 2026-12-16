"""Retention, hold, disposition and export contracts (ENG-024).

These contracts support a synthetic evaluation profile only. Retention periods are test values,
not legal retention periods; the system is not a regulatory recordkeeper and provides no WORM
storage. Digests detect change; they do not make storage immutable.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID, uuid5

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from cdos.evidence.models import (
    Classification,
    Digest,
    EvidenceKind,
    RetentionClass,
    sha256_hex,
)

MAX_RETENTION_DAYS = 3650
MAX_HOLD_ITEMS = 50
MAX_DISPOSITION_ITEMS = 50
MAX_EXPORT_ITEMS = 50
MAX_PLAN_ITEMS = 500
_REF_NAMESPACE = UUID("5f0c8b51-0b6e-4c5e-9a43-6e0b5d2a2401")

MatterRef = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:-]{1,64}$")]


class RecordClass(StrEnum):
    """Records classes, separate from telemetry and from the ENG-008 retention label."""

    EVIDENCE_QUERY_RESULT_SUMMARY = "evidence_query_result_summary"
    EVIDENCE_NORMALIZED_EVENT_SAMPLE = "evidence_normalized_event_sample"
    EVIDENCE_ASSESSMENT_OUTPUT = "evidence_assessment_output"
    EVIDENCE_AI_INVENTORY_SNAPSHOT = "evidence_ai_inventory_snapshot"
    EVIDENCE_COLLECTION_BATCH = "evidence_collection_batch"
    FINDINGS_REPORT = "findings_report"
    # Policies may document audit retention, but the disposition path never deletes audit.
    AUDIT_EVENT = "audit_event"

    @property
    def disposable(self) -> bool:
        return self is not RecordClass.AUDIT_EVENT


def record_class_for(kind: EvidenceKind) -> RecordClass:
    if kind is EvidenceKind.REPORT:
        return RecordClass.FINDINGS_REPORT
    return RecordClass(f"evidence_{kind.value}")


LABEL_DAYS: dict[RetentionClass, int] = {
    RetentionClass.EVAL_30D: 30,
    RetentionClass.EVAL_90D: 90,
    RetentionClass.EVAL_365D: 365,
}


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


def policy_ref(tenant_id: UUID, record_class: RecordClass, version: int) -> UUID:
    """Stable audit resource ID for a (tenant, class, version) policy key."""
    return uuid5(_REF_NAMESPACE, f"{tenant_id}:{record_class.value}:{version}")


class RetentionPolicyDraft(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    record_class: RecordClass
    retention_days: int = Field(ge=1, le=MAX_RETENTION_DAYS)


class RetentionPolicy(BaseModel):
    """A proposed policy version; it has no effect until a different custodian approves it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    record_class: RecordClass
    version: int = Field(ge=1, le=1000)
    retention_days: int = Field(ge=1, le=MAX_RETENTION_DAYS)
    proposed_by: UUID
    proposed_membership_id: UUID
    proposed_at: AwareDatetime
    policy_digest: Digest

    @field_validator("proposed_at")
    @classmethod
    def _as_utc(cls, value: datetime) -> datetime:
        return _utc(value)

    def compute_digest(self) -> str:
        return sha256_hex(self.model_dump(mode="json", exclude={"policy_digest"}))


class PolicyApproval(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    record_class: RecordClass
    version: int
    approved_by: UUID
    approved_membership_id: UUID
    approved_at: AwareDatetime
    policy_digest: Digest


class ApprovedPolicy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    record_class: RecordClass
    version: int
    retention_days: int


def effective_policies(rows: list[ApprovedPolicy]) -> dict[RecordClass, ApprovedPolicy]:
    """Latest approved version per class wins; earlier approved versions are superseded."""
    latest: dict[RecordClass, ApprovedPolicy] = {}
    for row in rows:
        current = latest.get(row.record_class)
        if current is None or row.version > current.version:
            latest[row.record_class] = row
    return latest


class HoldReason(StrEnum):
    LEGAL_MATTER = "legal_matter"
    INVESTIGATION = "investigation"
    RECORDS_REQUEST = "records_request"


class ReleaseReason(StrEnum):
    MATTER_CLOSED = "matter_closed"
    PLACED_IN_ERROR = "placed_in_error"


class HoldScope(BaseModel):
    """Either explicit items or a query scope (class, job, sealed window), never both."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_ids: tuple[UUID, ...] = Field(default=(), max_length=MAX_HOLD_ITEMS)
    record_class: RecordClass | None = None
    job_id: UUID | None = None
    sealed_from: AwareDatetime | None = None
    sealed_to: AwareDatetime | None = None

    @property
    def kind(self) -> Literal["items", "query"]:
        return "items" if self.evidence_ids else "query"

    @model_validator(mode="after")
    def _shape(self) -> HoldScope:
        query = (self.record_class, self.job_id, self.sealed_from, self.sealed_to)
        has_query = any(value is not None for value in query)
        if bool(self.evidence_ids) == has_query:
            raise ValueError("hold scope must be items or a query scope")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("duplicate evidence IDs")
        if self.record_class is not None and not self.record_class.disposable:
            raise ValueError("audit records are never disposed and need no hold")
        if (
            self.sealed_from is not None
            and self.sealed_to is not None
            and self.sealed_to <= self.sealed_from
        ):
            raise ValueError("invalid hold window")
        return self


class HoldRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    scope: HoldScope
    reason: HoldReason
    matter_ref: MatterRef


class LegalHold(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    hold_id: UUID
    scope: HoldScope
    reason: HoldReason
    matter_ref: MatterRef
    placed_by: UUID
    placed_membership_id: UUID
    placed_at: AwareDatetime


class HoldEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    hold_id: UUID
    sequence: Literal[1, 2]
    action: Literal["placed", "released"]
    reason_code: str
    actor_id: UUID
    membership_id: UUID
    recorded_at: AwareDatetime


class DispositionStatus(StrEnum):
    ELIGIBLE = "eligible"
    HELD = "held"
    NOT_YET_ELIGIBLE = "not_yet_eligible"
    UNKNOWN_CLASS = "unknown_class"
    # A superseded version is kept while its successor exists (the version chain references it).
    CHAIN_DEPENDENCY = "chain_dependency"


class ItemFacts(BaseModel):
    """Facts read under lock for one evidence record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: UUID
    kind: EvidenceKind
    retention_class: RetentionClass
    sealed_at: AwareDatetime
    held: bool
    has_successor: bool


class Evaluation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: DispositionStatus
    record_class: RecordClass
    policy_version: int | None
    retention_days: int | None
    eligible_at: AwareDatetime | None


def evaluate(
    facts: ItemFacts, policies: dict[RecordClass, ApprovedPolicy], now: datetime
) -> Evaluation:
    """Deny by default. Hold precedence first; no approved policy means unknown class.

    The effective period is the longer of the approved policy and the sealed ENG-008 label, so
    a policy can never shorten what the record was sealed with.
    """
    record_class = record_class_for(facts.kind)
    policy = policies.get(record_class)
    days = max(policy.retention_days, LABEL_DAYS[facts.retention_class]) if policy else None
    eligible_at = _utc(facts.sealed_at) + timedelta(days=days) if days is not None else None
    if facts.held:
        status = DispositionStatus.HELD
    elif policy is None or eligible_at is None:
        status = DispositionStatus.UNKNOWN_CLASS
    elif facts.has_successor:
        status = DispositionStatus.CHAIN_DEPENDENCY
    elif _utc(now) < eligible_at:
        status = DispositionStatus.NOT_YET_ELIGIBLE
    else:
        status = DispositionStatus.ELIGIBLE
    return Evaluation(
        status=status,
        record_class=record_class,
        policy_version=policy.version if policy else None,
        retention_days=days,
        eligible_at=eligible_at,
    )


class PlanRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    record_classes: frozenset[RecordClass] | None = None


class PlanItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: UUID
    record_class: RecordClass
    status: DispositionStatus
    policy_version: int | None
    retention_days: int | None
    eligible_at: AwareDatetime | None
    record_digest: Digest


class DispositionPlan(BaseModel):
    """Dry run only; nothing is changed. Execution re-evaluates every item under lock."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_id: UUID
    tenant_id: UUID
    generated_at: AwareDatetime
    items: tuple[PlanItem, ...]
    truncated: bool
    plan_digest: Digest

    def recompute_digest(self) -> str:
        return sha256_hex(self.model_dump(mode="json", exclude={"plan_digest"}))


class DispositionRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=MAX_DISPOSITION_ITEMS)
    reason: Literal["retention_expired"] = "retention_expired"

    @field_validator("evidence_ids")
    @classmethod
    def _unique(cls, value: tuple[UUID, ...]) -> tuple[UUID, ...]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate evidence IDs")
        return value


class ItemOutcome(StrEnum):
    DISPOSED = "disposed"
    HELD = "held"
    NOT_YET_ELIGIBLE = "not_yet_eligible"
    UNKNOWN_CLASS = "unknown_class"
    CHAIN_DEPENDENCY = "chain_dependency"
    INTEGRITY_MISMATCH = "integrity_mismatch"
    NOT_FOUND = "not_found"


class Tombstone(BaseModel):
    """What remains after disposition: identifiers, digests, policy and an audited reason."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    evidence_id: UUID
    version: int
    kind: EvidenceKind
    record_class: RecordClass
    classification: Classification
    content_digest: Digest
    record_digest: Digest
    sealed_at: AwareDatetime
    policy_version: int
    retention_days: int
    eligible_at: AwareDatetime
    run_id: UUID
    reason_code: Literal["retention_expired"]
    disposed_by: UUID
    disposed_membership_id: UUID
    disposed_at: AwareDatetime
    tombstone_digest: Digest

    @field_validator("sealed_at", "eligible_at", "disposed_at")
    @classmethod
    def _as_utc(cls, value: datetime) -> datetime:
        return _utc(value)

    def compute_digest(self) -> str:
        return sha256_hex(self.model_dump(mode="json", exclude={"tombstone_digest"}))


def verify_tombstone(tombstone: Tombstone) -> bool:
    return tombstone.compute_digest() == tombstone.tombstone_digest


def seal_tombstone(values: dict[str, Any]) -> Tombstone:
    unsigned = Tombstone.model_validate(values | {"tombstone_digest": "0" * 64})
    return unsigned.model_copy(update={"tombstone_digest": unsigned.compute_digest()})


class DispositionResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: UUID
    tenant_id: UUID
    outcomes: tuple[tuple[UUID, ItemOutcome], ...]
    tombstones: tuple[Tombstone, ...]


class ExportSelection(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=MAX_EXPORT_ITEMS)

    @field_validator("evidence_ids")
    @classmethod
    def _unique(cls, value: tuple[UUID, ...]) -> tuple[UUID, ...]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate evidence IDs")
        return value


class RetentionExportItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: UUID
    version: int
    kind: EvidenceKind
    record_class: RecordClass
    classification: Classification
    content_digest: Digest
    record_digest: Digest
    retention_class: RetentionClass
    held: bool
    policy_version: int | None
    eligible_at: AwareDatetime | None


class RetentionExportExcluded(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: UUID
    reason: Literal["above_clearance"]


class RetentionExportDisposed(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: UUID
    record_digest: Digest
    tombstone_digest: Digest
    disposed_at: AwareDatetime


class RetentionExportManifest(BaseModel):
    """Manifest of references and digests only; content and files are not produced."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest_id: UUID
    tenant_id: UUID
    requester_actor_id: UUID
    requester_membership_id: UUID
    clearance: Classification
    generated_at: AwareDatetime
    items: tuple[RetentionExportItem, ...]
    excluded: tuple[RetentionExportExcluded, ...]
    disposed: tuple[RetentionExportDisposed, ...]
    manifest_digest: Digest

    def recompute_digest(self) -> str:
        return sha256_hex(self.model_dump(mode="json", exclude={"manifest_digest"}))
