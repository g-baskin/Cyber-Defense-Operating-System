"""Collection batch: the rows a succeeded fixture query returned, as bounded sealed evidence.

A batch is built from the worker's verified ``QueryResult`` (sample operation, complete or
partial state only) and sealed by the job service in the transaction that finishes the job.
It is bounded by the ENG-008 content limits: at most ``MAX_BATCH_ROWS`` rows and
``MAX_CONTENT_BYTES`` canonical bytes. Rows that do not fit are left out and the batch is
marked partial (``row_limit`` or ``byte_limit``), never complete. ``result_sha256`` is the job
summary digest over all returned rows, so an untruncated batch is bound to its job's result.

The content holds no generated IDs or wall-clock values beyond the result's own retrieval
time, so the same fixture, query and reference clock give the same content digest.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictInt, ValidationError

from cdos.connectors.capabilities import ConnectorCapability, FieldName, QueryOperation
from cdos.connectors.query import QueryBudget, TimeInterval
from cdos.connectors.results import (
    PartialReason,
    QueryResult,
    QueryScope,
    QueryState,
    SampleRow,
    SourceTimes,
)
from cdos.evidence.models import (
    MAX_CONTENT_BYTES,
    MAX_LIST_ITEMS,
    Classification,
    EvidenceDraft,
    EvidenceKind,
    RetentionClass,
    canonical_json,
)
from cdos.jobs.models import QueryResultSummary

BATCH_FORMAT: Final = "cdos.collection.batch/v1"
MAX_BATCH_ROWS: Final = MAX_LIST_ITEMS
BATCH_CLASSIFICATION: Final = Classification.INTERNAL
BATCH_RETENTION: Final = RetentionClass.EVAL_30D
_FLOAT_KEY: Final = "float"


class BatchContractError(ValueError):
    """The result cannot be represented as a collection batch (no batch is sealed)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class CollectionBatch(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    record_format: Literal["cdos.collection.batch/v1"] = BATCH_FORMAT
    tenant_id: UUID
    source_id: str = Field(min_length=1, max_length=200)
    connector_id: str = Field(min_length=1, max_length=64)
    capability_version: str = Field(min_length=1, max_length=64)
    profile_ref: str = Field(pattern=r"^[A-Za-z0-9._-]{1,40}$")
    schema_ref: str = Field(pattern=r"^[A-Za-z0-9._-]{1,40}$")
    interval: TimeInterval
    fields: tuple[FieldName, ...]
    budget: QueryBudget
    state: Literal["complete", "partial"]
    partial_reasons: tuple[PartialReason, ...] = ()
    matched_count: StrictInt | None = Field(default=None, ge=0)
    returned_count: StrictInt = Field(ge=0)
    truncated: bool
    result_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    retrieved_at: AwareDatetime
    source_times: SourceTimes | None = None
    rows: tuple[SampleRow, ...] = Field(max_length=MAX_BATCH_ROWS)

    # -- construction ---------------------------------------------------------------------

    @classmethod
    def from_result(
        cls, result: QueryResult, *, tenant_id: UUID, capability: ConnectorCapability
    ) -> CollectionBatch:
        """Bound the verified rows into a batch; raises ``BatchContractError`` if not possible."""
        if result.state not in (QueryState.COMPLETE, QueryState.PARTIAL):
            raise BatchContractError("no_data_state")
        scope = result.scope
        if scope is None or scope.operation is not QueryOperation.SAMPLE:
            raise BatchContractError("not_a_sample")
        if result.retrieved_at is None:
            raise BatchContractError("retrieval_time_missing")
        base = cls(
            tenant_id=tenant_id,
            source_id=scope.source_id,
            connector_id=capability.connector_id,
            capability_version=capability.capability_version,
            profile_ref=_label(capability.profile_ref.artifact_id, capability.profile_ref.version),
            schema_ref=_label(capability.schema_ref.artifact_id, capability.schema_ref.version),
            interval=scope.interval,
            fields=scope.fields,
            budget=scope.budget,
            state="complete" if result.state is QueryState.COMPLETE else "partial",
            partial_reasons=tuple(sorted(result.partial_reasons)),
            matched_count=result.matched_count,
            returned_count=len(result.rows),
            truncated=False,
            result_sha256=QueryResultSummary.from_result(result).result_sha256,
            retrieved_at=result.retrieved_at,
            source_times=result.source_times,
            rows=(),
        )
        rows = result.rows
        whole = base.model_copy(update={"rows": rows})
        if len(rows) <= MAX_BATCH_ROWS and _fits(whole):
            return whole
        # Truncation is needed. Admission measures the final partial envelope (truncated,
        # partial, with the limit reason), so the kept prefix always fits as sealed.
        cap = PartialReason.ROW_LIMIT if len(rows) > MAX_BATCH_ROWS else PartialReason.BYTE_LIMIT
        marked = _marked(base, cap)
        kept: list[SampleRow] = []
        for row in rows[:MAX_BATCH_ROWS]:
            if not _fits(marked.model_copy(update={"rows": (*kept, row)})):
                if cap is PartialReason.ROW_LIMIT:
                    marked = _marked(base, PartialReason.BYTE_LIMIT)
                    cap = PartialReason.BYTE_LIMIT
                    while kept and not _fits(marked.model_copy(update={"rows": tuple(kept)})):
                        kept.pop()
                break
            kept.append(row)
        batch = marked.model_copy(update={"rows": tuple(kept)})
        if not _fits(batch):
            raise BatchContractError("batch_too_large")
        return batch

    # -- evidence encoding ----------------------------------------------------------------

    def content(self) -> dict[str, Any]:
        """ENG-008 content: content keys must be plain identifiers, so dotted field names are
        listed once and rows use positional keys ``f<index>``. Missing values are absent keys;
        explicit nulls stay null. Floats (excluded from evidence) are tagged decimal strings."""
        index = {name: position for position, name in enumerate(self.fields)}
        rows = []
        for row in self.rows:
            encoded: dict[str, Any] = {}
            for name, value in row.values.items():
                encoded[f"f{index[name]}"] = _encode(value)
            rows.append(dict(sorted(encoded.items(), key=lambda item: int(item[0][1:]))))
        return {
            "record_format": self.record_format,
            "tenant_id": str(self.tenant_id),
            "source_id": self.source_id,
            "connector_id": self.connector_id,
            "capability_version": self.capability_version,
            "profile_ref": self.profile_ref,
            "schema_ref": self.schema_ref,
            "interval": {
                "start": _iso(self.interval.start),
                "end": _iso(self.interval.end),
            },
            "fields": list(self.fields),
            "budget": self.budget.model_dump(mode="json"),
            "state": self.state,
            "partial_reasons": [reason.value for reason in self.partial_reasons],
            "matched_count": self.matched_count,
            "returned_count": self.returned_count,
            "truncated": self.truncated,
            "result_sha256": self.result_sha256,
            "retrieved_at": _iso(self.retrieved_at),
            "source_times": (
                None
                if self.source_times is None
                else {
                    key: None if value is None else _iso(value)
                    for key, value in self.source_times.model_dump().items()
                }
            ),
            "rows": rows,
        }

    @classmethod
    def from_content(cls, content: dict[str, Any]) -> CollectionBatch:
        """Parse sealed content back; any shape problem raises ``BatchContractError``."""
        try:
            fields = content["fields"]
            rows = []
            for encoded in content["rows"]:
                values: dict[str, Any] = {}
                for key, value in encoded.items():
                    if not key.startswith("f") or not key[1:].isdigit():
                        raise BatchContractError("content_invalid")
                    values[fields[int(key[1:])]] = _decode(value)
                rows.append({"values": values})
            raw = {key: value for key, value in content.items() if key != "rows"}
            return cls.model_validate(raw | {"rows": rows})
        except (KeyError, IndexError, TypeError, AttributeError, ValidationError):
            raise BatchContractError("content_invalid") from None

    def draft(self, job_id: UUID) -> EvidenceDraft:
        return EvidenceDraft(
            kind=EvidenceKind.COLLECTION_BATCH,
            classification=BATCH_CLASSIFICATION,
            job_id=job_id,
            profile_version=self.profile_ref,
            mapping_version="none",
            schema_version=self.schema_ref,
            source_ref=f"source:{self.source_id}".lower(),
            window_start=self.interval.start,
            window_end=self.interval.end,
            retention_class=BATCH_RETENTION,
            content=self.content(),
        )

    # -- hand-off to health ---------------------------------------------------------------

    def to_result(self, query_ref: str) -> QueryResult:
        """The batch as a verified-shape result for ENG-014 (one row per stored row)."""
        return QueryResult(
            query_ref=query_ref,
            state=QueryState.COMPLETE if self.state == "complete" else QueryState.PARTIAL,
            scope=QueryScope(
                source_id=self.source_id,
                operation=QueryOperation.SAMPLE,
                interval=self.interval,
                fields=self.fields,
                budget=self.budget,
            ),
            partial_reasons=frozenset(self.partial_reasons),
            rows=self.rows,
            matched_count=self.matched_count,
            retrieved_at=self.retrieved_at,
            source_times=self.source_times,
        )


@dataclass(frozen=True)
class BatchSource:
    """What a worker hands to the job service: the full verified result and the capability.

    The job service derives the capped batch itself from this result after binding it to the
    job summary, so a caller cannot supply its own rows or truncation flag.
    """

    result: QueryResult
    capability: ConnectorCapability


def _fits(batch: CollectionBatch) -> bool:
    return len(canonical_json(batch.content())) <= MAX_CONTENT_BYTES


def _marked(base: CollectionBatch, cap: PartialReason) -> CollectionBatch:
    reasons = tuple(sorted({*base.partial_reasons, cap}))
    return base.model_copy(
        update={"truncated": True, "state": "partial", "partial_reasons": reasons}
    )


def _label(artifact: str, version: str) -> str:
    label = f"{artifact}-{version}"
    if len(label) > 40:
        raise BatchContractError("label_too_long")
    return label


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _encode(value: object) -> object:
    if isinstance(value, float):
        return {_FLOAT_KEY: repr(value)}
    return value


def _decode(value: object) -> object:
    if isinstance(value, dict):
        if set(value) != {_FLOAT_KEY} or not isinstance(value[_FLOAT_KEY], str):
            raise BatchContractError("content_invalid")
        return float(value[_FLOAT_KEY])
    return value
