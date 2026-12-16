"""Typed results for sample-first format onboarding (ENG-018, V03).

Results carry counts, types and digests only. Raw sample values are never copied into a result.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class SampleFormat(StrEnum):
    JSON_OBJECT = "json_object"
    NDJSON = "ndjson"
    CSV = "csv"
    SYSLOG_RFC5424 = "syslog_rfc5424"
    SYSLOG_RFC3164 = "syslog_rfc3164"
    KEY_VALUE = "key_value"


FORMAT_ORDER: tuple[SampleFormat, ...] = tuple(SampleFormat)


class OnboardingErrorCode(StrEnum):
    INVALID_INPUT_TYPE = "invalid_input_type"
    EMPTY_SAMPLE = "empty_sample"
    SAMPLE_TOO_LARGE = "sample_too_large"
    INVALID_UTF8 = "invalid_utf8"
    TOO_MANY_LINES = "too_many_lines"
    LINE_TOO_LONG = "line_too_long"
    NESTING_TOO_DEEP = "nesting_too_deep"
    TOO_MANY_FIELDS = "too_many_fields"
    FIELD_NAME_TOO_LONG = "field_name_too_long"
    MALFORMED_RECORD = "malformed_record"
    UNSUPPORTED_STRUCTURE = "unsupported_structure"
    INVALID_UNICODE_ESCAPE = "invalid_unicode_escape"  # unpaired surrogate from a JSON escape
    PARSER_ERROR = "parser_error"  # unexpected internal fault, mapped instead of raised


# Hard limits reject the whole sample even when another format matched (priority order).
LIMIT_CODES: tuple[OnboardingErrorCode, ...] = (
    OnboardingErrorCode.NESTING_TOO_DEEP,
    OnboardingErrorCode.TOO_MANY_FIELDS,
    OnboardingErrorCode.FIELD_NAME_TOO_LONG,
)


class InertFlagKind(StrEnum):
    BYTE_ORDER_MARK = "byte_order_mark"
    CONTROL_CHARACTER = "control_character"
    BIDI_CONTROL = "bidi_control"
    FORMULA_PREFIX = "formula_prefix"
    MARKUP = "markup"
    UNSAFE_FIELD_NAME = "unsafe_field_name"


class PrimitiveType(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    NUMBER = "number"
    BOOLEAN = "boolean"
    NULL = "null"
    OBJECT = "object"
    ARRAY = "array"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class InertFlag(_Frozen):
    """Suspicious text was seen, kept as inert data and never evaluated or echoed."""

    kind: InertFlagKind
    count: int = Field(ge=1)
    first_line: int = Field(ge=1)


class FieldSummary(_Frozen):
    name: str
    present_count: int = Field(ge=0)
    null_count: int = Field(ge=0)
    empty_count: int = Field(ge=0)
    max_length: int = Field(ge=0)
    type_counts: dict[PrimitiveType, int]


class FieldInventory(_Frozen):
    record_count: int = Field(ge=0)
    fields: tuple[FieldSummary, ...]


class CandidateStatus(StrEnum):
    MATCHED = "matched"
    NOT_MATCHED = "not_matched"
    FAILED = "failed"  # a hard limit was exceeded


class FormatCandidate(_Frozen):
    format: SampleFormat
    status: CandidateStatus
    confidence: float = Field(ge=0.0, le=1.0)
    records_examined: int = Field(ge=0)
    conforming: int = Field(ge=0)
    nonconforming: int = Field(ge=0)
    sniffed_failures: int = Field(ge=0)
    error_code: OnboardingErrorCode | None = None
    error_line: int | None = None
    inventory: FieldInventory | None = None
    flags: tuple[InertFlag, ...] = ()


class ClassificationStatus(StrEnum):
    CLASSIFIED = "classified"
    UNKNOWN = "unknown"
    REJECTED = "rejected"


class UnknownReason(StrEnum):
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    AMBIGUOUS = "ambiguous"


class ClassificationResult(_Frozen):
    classifier_version: str
    status: ClassificationStatus
    proposed_format: SampleFormat | None = None
    unknown_reason: UnknownReason | None = None
    error_code: OnboardingErrorCode | None = None
    error_line: int | None = None
    sample_sha256: str | None = None
    sample_bytes: int | None = None
    line_count: int = Field(ge=0)
    candidates: tuple[FormatCandidate, ...] = ()
    flags: tuple[InertFlag, ...] = ()

    @property
    def alternatives(self) -> tuple[FormatCandidate, ...]:
        """Candidates with any conforming evidence, excluding the proposal."""

        return tuple(
            c for c in self.candidates if c.confidence > 0 and c.format != self.proposed_format
        )
