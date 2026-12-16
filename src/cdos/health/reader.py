"""Read the latest sealed ENG-014/021 health assessment per source (ENG-023d).

Reads ENG-008 ``assessment_output`` evidence whose content is a ``cdos.health.assessment/v1``
record, through the runtime role under transaction-local tenant context and forced RLS. A record
that no longer verifies as sealed, or whose content is bound to another tenant or source, fails
the read closed rather than being shown or silently skipped.
"""

from __future__ import annotations

from typing import Final
from uuid import UUID

from sqlalchemy import Engine, select

from cdos.evidence.models import EvidenceKind, SealedEvidence, verify_integrity
from cdos.health.models import HealthAssessment
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import evidence_record

RECORD_FORMAT: Final = "cdos.health.assessment/v1"
MAX_HEALTH_RECORDS: Final = 2000


class HealthRecordInvalid(Exception):
    """Fixed, non-reflective failure for a record that cannot be trusted as sealed health."""


class SealedHealth:
    __slots__ = ("assessment", "evidence")

    def __init__(self, evidence: SealedEvidence, assessment: HealthAssessment) -> None:
        self.evidence = evidence
        self.assessment = assessment


def parse_sealed_health(record: SealedEvidence, tenant_id: UUID) -> SealedHealth:
    if record.tenant_id != tenant_id or not verify_integrity(record):
        raise HealthRecordInvalid()
    content = dict(record.content)
    if content.pop("record_format", None) != RECORD_FORMAT:
        raise HealthRecordInvalid()
    try:
        assessment = HealthAssessment.model_validate(content)
    except ValueError:
        raise HealthRecordInvalid() from None
    if assessment.tenant_id != tenant_id or record.source_ref != f"source:{assessment.source_id}":
        raise HealthRecordInvalid()
    return SealedHealth(record, assessment)


def latest_per_source(records: list[SealedHealth]) -> dict[UUID, SealedHealth]:
    """Most recent seal per source; ties break on evidence ID so the choice is deterministic."""
    latest: dict[UUID, SealedHealth] = {}
    for item in sorted(records, key=lambda h: (h.evidence.sealed_at, h.evidence.evidence_id)):
        latest[item.assessment.source_id] = item
    return latest


class PostgresHealthReader:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def latest(self, tenant_id: UUID) -> dict[UUID, SealedHealth]:
        statement = (
            select(evidence_record)
            .where(evidence_record.c.kind == EvidenceKind.ASSESSMENT_OUTPUT.value)
            .where(evidence_record.c.content["record_format"].astext == RECORD_FORMAT)
            .order_by(evidence_record.c.sealed_at, evidence_record.c.evidence_id)
            .limit(MAX_HEALTH_RECORDS + 1)
        )
        with tenant_transaction(self._engine, tenant_id) as connection:
            rows = [
                SealedEvidence.model_validate(dict(r._mapping))
                for r in connection.execute(statement)
            ]
        if len(rows) > MAX_HEALTH_RECORDS:
            raise HealthRecordInvalid()
        return latest_per_source([parse_sealed_health(row, tenant_id) for row in rows])
