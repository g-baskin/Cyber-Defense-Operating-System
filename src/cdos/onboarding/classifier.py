"""Deterministic format classifier for in-memory synthetic samples (ENG-018; V03, S07, S09).

Every supported format is scored as the share of non-blank records that conform. The result is a
ranked candidate list. ``unknown`` is returned when the best score is below the threshold or the
top two are within the ambiguity margin; hard-limit breaches and malformed-only samples are
``rejected`` with a stable code. The classifier never guesses silently and never evaluates content.
"""

from __future__ import annotations

from .inventory import build_inventory
from .limits import AMBIGUITY_MARGIN, CLASSIFIER_VERSION, CLASSIFY_THRESHOLD
from .models import (
    FORMAT_ORDER,
    LIMIT_CODES,
    CandidateStatus,
    ClassificationResult,
    ClassificationStatus,
    FormatCandidate,
    OnboardingErrorCode,
    SampleFormat,
    UnknownReason,
)
from .parsers import PARSERS, FormatLimitError
from .text import DecodedSample, SampleError, decode_sample


def _result(
    status: ClassificationStatus,
    decoded: DecodedSample | None,
    candidates: tuple[FormatCandidate, ...] = (),
    *,
    proposed: SampleFormat | None = None,
    reason: UnknownReason | None = None,
    code: OnboardingErrorCode | None = None,
    line: int | None = None,
) -> ClassificationResult:
    return ClassificationResult(
        classifier_version=CLASSIFIER_VERSION,
        status=status,
        proposed_format=proposed,
        unknown_reason=reason,
        error_code=code,
        error_line=line,
        sample_sha256=decoded.sha256 if decoded else None,
        sample_bytes=decoded.byte_count if decoded else None,
        line_count=len(decoded.lines) if decoded else 0,
        candidates=candidates,
        flags=decoded.flags if decoded else (),
    )


def _limit_rank(candidate: FormatCandidate) -> tuple[int, int]:
    code = candidate.error_code
    rank = LIMIT_CODES.index(code) if code in LIMIT_CODES else len(LIMIT_CODES)
    return rank, FORMAT_ORDER.index(candidate.format)


def classify_sample(sample: bytes) -> ClassificationResult:
    """Classify an in-memory sample. Accepts bytes only; paths, text and streams are refused.

    Never raises: any unexpected internal fault becomes a ``parser_error`` rejection.
    """

    try:
        return _classify(sample)
    except Exception:  # noqa: BLE001 - final fail-safe guard; no detail is echoed
        return _result(ClassificationStatus.REJECTED, None, code=OnboardingErrorCode.PARSER_ERROR)


def _classify(sample: bytes) -> ClassificationResult:
    try:
        decoded = decode_sample(sample)
    except SampleError as exc:
        return _result(ClassificationStatus.REJECTED, None, code=exc.code, line=exc.line)

    candidates: list[FormatCandidate] = []
    for fmt, parser in PARSERS:
        try:
            outcome = parser(decoded.lines)
            confidence = outcome.confidence()
            inventory = build_inventory(outcome.records) if confidence > 0 else None
        except Exception as exc:  # noqa: BLE001 - limits and unexpected faults both fail safely
            limit = exc if isinstance(exc, FormatLimitError) else None
            candidates.append(
                FormatCandidate(
                    format=fmt,
                    status=CandidateStatus.FAILED,
                    confidence=0.0,
                    records_examined=0,
                    conforming=0,
                    nonconforming=0,
                    sniffed_failures=0,
                    error_code=limit.code if limit else OnboardingErrorCode.PARSER_ERROR,
                    error_line=limit.line if limit else None,
                )
            )
            continue
        candidates.append(
            FormatCandidate(
                format=fmt,
                status=CandidateStatus.MATCHED if confidence > 0 else CandidateStatus.NOT_MATCHED,
                confidence=confidence,
                records_examined=outcome.examined,
                conforming=outcome.conforming,
                nonconforming=outcome.examined - outcome.conforming,
                sniffed_failures=outcome.sniffed_failures,
                error_code=outcome.error_code,
                error_line=outcome.error_line,
                inventory=inventory,
                flags=outcome.flags.freeze() if confidence > 0 else (),
            )
        )
    ranked = tuple(sorted(candidates, key=lambda c: (-c.confidence, FORMAT_ORDER.index(c.format))))
    rejected = ClassificationStatus.REJECTED
    unknown = ClassificationStatus.UNKNOWN
    failed = [c for c in ranked if c.status is CandidateStatus.FAILED]
    if failed:
        worst = min(failed, key=_limit_rank)
        return _result(rejected, decoded, ranked, code=worst.error_code, line=worst.error_line)

    top, second = ranked[0], ranked[1]
    if top.confidence == 0:
        sniffed = [c for c in candidates if c.error_code is not None]
        if sniffed:
            first = sniffed[0]
            return _result(rejected, decoded, ranked, code=first.error_code, line=first.error_line)
        return _result(unknown, decoded, ranked, reason=UnknownReason.INSUFFICIENT_EVIDENCE)
    if second.confidence > 0 and top.confidence - second.confidence < AMBIGUITY_MARGIN:
        return _result(unknown, decoded, ranked, reason=UnknownReason.AMBIGUOUS)
    if top.confidence < CLASSIFY_THRESHOLD:
        return _result(unknown, decoded, ranked, reason=UnknownReason.INSUFFICIENT_EVIDENCE)
    return _result(ClassificationStatus.CLASSIFIED, decoded, ranked, proposed=top.format)
