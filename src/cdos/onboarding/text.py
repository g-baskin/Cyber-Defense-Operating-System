"""Strict, bounded decoding of an in-memory sample and inert-text checks (ENG-018; S02, S09).

Only bytes are accepted: no file paths, URLs or streams. Nothing here evaluates content.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from .limits import MAX_LINE_LENGTH, MAX_LINES, MAX_SAMPLE_BYTES
from .models import InertFlag, InertFlagKind, OnboardingErrorCode, PrimitiveType

_BIDI = frozenset(range(0x202A, 0x202F)) | frozenset(range(0x2066, 0x206A))
_NUMBER = re.compile(r"[+-]?(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?")
_INTEGER = re.compile(r"[+-]?\d{1,18}")
_MARKUP = re.compile(r"<\s*/?\s*[A-Za-z!?]|javascript\s*:", re.IGNORECASE)
_FORMULA_PREFIXES = frozenset("=+-@")


class SampleError(Exception):
    """The whole sample was refused before any format parsing."""

    def __init__(self, code: OnboardingErrorCode, line: int | None = None) -> None:
        super().__init__(code.value)
        self.code = code
        self.line = line


@dataclass
class FlagCounter:
    counts: dict[InertFlagKind, int] = field(default_factory=dict)
    first_line: dict[InertFlagKind, int] = field(default_factory=dict)

    def add(self, kind: InertFlagKind, line: int) -> None:
        self.counts[kind] = self.counts.get(kind, 0) + 1
        self.first_line.setdefault(kind, line)

    def freeze(self) -> tuple[InertFlag, ...]:
        return tuple(
            InertFlag(kind=kind, count=self.counts[kind], first_line=self.first_line[kind])
            for kind in InertFlagKind
            if kind in self.counts
        )


@dataclass(frozen=True)
class DecodedSample:
    lines: tuple[str, ...]
    byte_count: int
    sha256: str
    flags: tuple[InertFlag, ...]


def is_control(char: str) -> bool:
    code = ord(char)
    return (code < 0x20 and char != "\t") or 0x7F <= code <= 0x9F


def _control_kinds(text: str) -> set[InertFlagKind]:
    kinds: set[InertFlagKind] = set()
    for char in text:
        if is_control(char):
            kinds.add(InertFlagKind.CONTROL_CHARACTER)
        elif ord(char) in _BIDI:
            kinds.add(InertFlagKind.BIDI_CONTROL)
    return kinds


def check_value(value: str, line: int, flags: FlagCounter) -> None:
    """Flag suspicious text in one value. The value is never evaluated, rendered or echoed."""

    stripped = value.lstrip(" \t\r")
    if stripped[:1] in _FORMULA_PREFIXES and stripped != "-" and not _NUMBER.fullmatch(stripped):
        flags.add(InertFlagKind.FORMULA_PREFIX, line)
    if _MARKUP.search(value):
        flags.add(InertFlagKind.MARKUP, line)
    for kind in sorted(_control_kinds(value)):
        flags.add(kind, line)


def infer_text_type(value: str) -> PrimitiveType:
    if _INTEGER.fullmatch(value):
        return PrimitiveType.INTEGER
    if _NUMBER.fullmatch(value):
        return PrimitiveType.NUMBER
    if value.lower() in ("true", "false"):
        return PrimitiveType.BOOLEAN
    return PrimitiveType.STRING


def decode_sample(sample: object) -> DecodedSample:
    if isinstance(sample, memoryview):
        size = sample.nbytes
    elif isinstance(sample, bytes | bytearray):
        size = len(sample)
    else:
        raise SampleError(OnboardingErrorCode.INVALID_INPUT_TYPE)
    if size > MAX_SAMPLE_BYTES:
        raise SampleError(OnboardingErrorCode.SAMPLE_TOO_LARGE)
    data = bytes(sample)
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        bad_line = data.count(b"\n", 0, exc.start) + 1
        raise SampleError(OnboardingErrorCode.INVALID_UTF8, bad_line) from None
    flags = FlagCounter()
    if text.startswith("﻿"):
        text = text[1:]
        flags.add(InertFlagKind.BYTE_ORDER_MARK, 1)
    if not text.strip():
        raise SampleError(OnboardingErrorCode.EMPTY_SAMPLE)
    raw_lines = text.split("\n")
    if raw_lines[-1] == "":
        raw_lines.pop()
    if len(raw_lines) > MAX_LINES:
        raise SampleError(OnboardingErrorCode.TOO_MANY_LINES, MAX_LINES + 1)
    lines: list[str] = []
    for number, raw in enumerate(raw_lines, start=1):
        line = raw[:-1] if raw.endswith("\r") else raw
        if len(line) > MAX_LINE_LENGTH:
            raise SampleError(OnboardingErrorCode.LINE_TOO_LONG, number)
        for kind in sorted(_control_kinds(line)):
            flags.add(kind, number)
        lines.append(line)
    return DecodedSample(
        lines=tuple(lines),
        byte_count=size,
        sha256=hashlib.sha256(data).hexdigest(),
        flags=flags.freeze(),
    )
