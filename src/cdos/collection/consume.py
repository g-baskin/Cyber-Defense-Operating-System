"""Consume a sealed collection batch by reference: verify, normalize, and hand to health.

The normalizer never receives rows from a job directly. It is given a ``BatchRef`` (job ID,
evidence ID and expected content digest), reads the record through the audited ENG-008 read
(tenant from the principal, classification clearance, seal integrity), and then checks that
the record is a collection batch of that job, that its content digest is the expected one,
and that the content names the reader's tenant. Any mismatch is a ``BatchRejected`` with a
stable reason; nothing is normalized. The health input is rebuilt from the batch, and its
``result_ref`` cites both the batch digest and the digest of the normalized output.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from cdos.catalog import Catalog
from cdos.collection.batch import BatchContractError, CollectionBatch
from cdos.collection.bridge import BridgeError, bridge_digest, to_native
from cdos.connectors.results import QueryResult
from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import EvidenceKind, EvidenceRef, SealedEvidence, sha256_hex
from cdos.evidence.service import EvidenceService
from cdos.jobs.models import JobRecord, JobStatus
from cdos.normalize import NormalizedEvent, normalize_records

NORMALIZED_FORMAT: Final = "cdos.collection.normalized/v1"


class BatchRejected(Exception):
    """A batch reference that must not be consumed; ``reason`` is a stable code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class BatchRef(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    job_id: UUID
    evidence_id: UUID
    content_digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    @classmethod
    def from_job(cls, job: JobRecord) -> BatchRef | None:
        """The job's hand-off reference; None when the job produced no batch."""
        if (
            job.status is not JobStatus.SUCCEEDED
            or job.batch_evidence_id is None
            or job.batch_digest is None
        ):
            return None
        return cls(
            job_id=job.job_id, evidence_id=job.batch_evidence_id, content_digest=job.batch_digest
        )


def verify_batch_record(record: SealedEvidence, ref: BatchRef, tenant_id: UUID) -> CollectionBatch:
    """Checks after the sealed read; the seal itself is verified by the evidence service."""
    if record.kind is not EvidenceKind.COLLECTION_BATCH:
        raise BatchRejected("not_a_collection_batch")
    if record.tenant_id != tenant_id:
        raise BatchRejected("tenant_mismatch")
    if record.job_id != ref.job_id:
        raise BatchRejected("job_mismatch")
    if record.content_digest != ref.content_digest or sha256_hex(record.content) != (
        ref.content_digest
    ):
        raise BatchRejected("digest_mismatch")
    try:
        batch = CollectionBatch.from_content(record.content)
    except BatchContractError:
        raise BatchRejected("content_invalid") from None
    if batch.tenant_id != tenant_id:
        raise BatchRejected("tenant_mismatch")
    return batch


def load_batch(
    evidence: EvidenceService, principal: PrincipalContext, ref: BatchRef
) -> CollectionBatch:
    """Audited read in the principal's own tenant; a foreign ID reads as not found."""
    tenant_id = UUID(principal.tenant_id)
    record = evidence.read(principal, EvidenceRef(tenant_id=tenant_id, evidence_id=ref.evidence_id))
    return verify_batch_record(record, ref, tenant_id)


@dataclass(frozen=True)
class NormalizedBatch:
    batch: CollectionBatch
    batch_digest: str
    events: tuple[NormalizedEvent, ...]
    normalized_digest: str
    result: QueryResult
    result_ref: str


def normalized_digest(events: tuple[NormalizedEvent, ...], batch_digest: str) -> str:
    return sha256_hex(
        {
            "record_format": NORMALIZED_FORMAT,
            "batch_digest": batch_digest,
            "bridge_digest": bridge_digest(),
            "events": [event.model_dump(mode="json") for event in events],
        }
    )


def normalize_batch(
    batch: CollectionBatch,
    ref: BatchRef,
    *,
    catalog: Catalog,
    mapping_id: str,
    mapping_revision: int,
    product_version: str,
    edition: str,
) -> NormalizedBatch:
    """Bridge and normalize every stored row (one event per row, quarantine included)."""
    try:
        natives = to_native(batch)
    except BridgeError as error:
        raise BatchRejected(error.reason) from None
    events = normalize_records(
        natives,
        catalog=catalog,
        mapping_id=mapping_id,
        mapping_revision=mapping_revision,
        product_version=product_version,
        edition=edition,
    )
    digest = normalized_digest(events, ref.content_digest)
    result_ref = f"collection-batch:{ref.content_digest}:normalized:{digest}"
    return NormalizedBatch(
        batch=batch,
        batch_digest=ref.content_digest,
        events=events,
        normalized_digest=digest,
        result=batch.to_result(query_ref=f"collection-batch:{ref.content_digest}"),
        result_ref=result_ref,
    )
