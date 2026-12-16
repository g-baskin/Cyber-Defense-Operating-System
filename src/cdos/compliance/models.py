"""Versioned evidence-type-to-control mapping records (ENG-039, GRC-001, AI-002).

A mapping states that a CDOS evidence type is *relevant to* a control. It never states that a
control is implemented, effective or satisfied. Mappings follow the catalog review lifecycle:
candidate, then approved/rejected by a reviewer who is not the author.
"""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from cdos.catalog.models import ActorId, Review
from cdos.knowledge.controls import ControlFramework


class ComplianceErrorCode(StrEnum):
    UNKNOWN_CONTROL = "unknown_control"
    WITHDRAWN_CONTROL = "withdrawn_control"
    UNSUPPORTED_CATALOG_VERSION = "unsupported_catalog_version"
    DIGEST_MISMATCH = "digest_mismatch"
    RECORD_INVALID = "record_invalid"
    SELF_REVIEW_DENIED = "self_review_denied"
    TRANSITION_DENIED = "transition_denied"
    CROSS_TENANT_EVIDENCE = "cross_tenant_evidence"
    DUPLICATE_EVIDENCE = "duplicate_evidence"
    FRAMEWORK_NOT_PINNED = "framework_not_pinned"
    # ENG-039 evidence links: missing and other-tenant evidence share one code (no oracle).
    EVIDENCE_UNAVAILABLE = "evidence_unavailable"
    EVIDENCE_NOT_SEALED = "evidence_not_sealed"
    EVIDENCE_DIGEST_MISMATCH = "evidence_digest_mismatch"
    EVIDENCE_KIND_MISMATCH = "evidence_kind_mismatch"


class ComplianceError(Exception):
    """Stable, machine-readable rejection. Messages never echo evidence content."""

    def __init__(self, code: ComplianceErrorCode, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code


class EvidenceType(StrEnum):
    """CDOS evidence types that a mapping may relate to controls."""

    TENANT_ISOLATION_TEST = "tenant_isolation_test"
    AUTHORIZATION_POLICY_TEST = "authorization_policy_test"
    PROTECTED_AUDIT_RECORD = "protected_audit_record"
    DURABLE_JOB_RECORD = "durable_job_record"
    EVIDENCE_RECORD = "evidence_record"
    TELEMETRY_HEALTH_RESULT = "telemetry_health_result"
    SOURCE_INVENTORY_RECORD = "source_inventory_record"
    INPUT_VALIDATION_TEST = "input_validation_test"
    ATTACK_COVERAGE_ASSESSMENT = "attack_coverage_assessment"
    AI_INVENTORY_RECORD = "ai_inventory_record"
    DEPENDENCY_PROVENANCE_RECORD = "dependency_provenance_record"
    VULNERABILITY_SCAN_RESULT = "vulnerability_scan_result"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


ControlId = Annotated[str, Field(pattern=r"^[A-Z]{2}[A-Z0-9.()\-]{0,12}$")]
Text = Annotated[str, Field(min_length=10, max_length=600)]


class ControlRef(_Frozen):
    framework: ControlFramework
    control_id: ControlId

    @property
    def key(self) -> str:
        return f"{self.framework.value}:{self.control_id}"


class MappingEntry(_Frozen):
    entry_id: str = Field(pattern=r"^m-\d{3}$")
    evidence_type: EvidenceType
    controls: tuple[ControlRef, ...] = Field(min_length=1, max_length=20)
    rationale: Text
    applicability_note: Text

    @model_validator(mode="after")
    def unique_controls(self) -> Self:
        if len({c.key for c in self.controls}) != len(self.controls):
            raise ValueError(f"{self.entry_id}: duplicate control reference")
        return self


class ControlMappingSet(_Frozen):
    schema_: Literal["cdos.control-mapping/1"] = Field(alias="schema")
    mapping_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    revision: int = Field(ge=1, le=10_000)
    supersedes: int | None = Field(default=None, ge=1)
    synthetic: Literal[True]
    catalogs: dict[ControlFramework, str] = Field(min_length=1)
    entries: tuple[MappingEntry, ...] = Field(min_length=1, max_length=200)
    review: Review
    content_digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def structure(self) -> Self:
        expected = None if self.revision == 1 else self.revision - 1
        if self.supersedes != expected:
            raise ValueError("supersedes must name the previous revision")
        if len({e.entry_id for e in self.entries}) != len(self.entries):
            raise ValueError("duplicate entry_id")
        for entry in self.entries:
            for ref in entry.controls:
                if ref.framework not in self.catalogs:
                    raise ValueError(f"{entry.entry_id}: catalog {ref.framework.value} not pinned")
        return self

    def controls(self) -> tuple[ControlRef, ...]:
        seen: dict[str, ControlRef] = {}
        for entry in self.entries:
            for ref in entry.controls:
                seen.setdefault(ref.key, ref)
        return tuple(seen[k] for k in sorted(seen))


def canonical_bytes(mapping: ControlMappingSet) -> bytes:
    body = mapping.model_dump(mode="json", by_alias=True, exclude={"content_digest"})
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def compute_digest(mapping: ControlMappingSet) -> str:
    return hashlib.sha256(canonical_bytes(mapping)).hexdigest()


def seal(mapping: ControlMappingSet) -> ControlMappingSet:
    return mapping.model_copy(update={"content_digest": compute_digest(mapping)})


__all__ = [
    "ActorId",
    "ComplianceError",
    "ComplianceErrorCode",
    "ControlMappingSet",
    "ControlRef",
    "EvidenceType",
    "MappingEntry",
    "compute_digest",
    "seal",
]
