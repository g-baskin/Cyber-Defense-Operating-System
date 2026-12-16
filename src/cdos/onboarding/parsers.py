"""Bounded stdlib parsers for synthetic onboarding samples (ENG-018; V03, S09a).

Each parser reads already-decoded lines, counts conforming and sniffed-but-malformed records and
keeps only per-field observations (name, primitive type, length). Hard limits raise
``FormatLimitError``. Content is never evaluated; JSON depth is checked before parsing.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from .limits import MAX_FIELD_NAME_LENGTH, MAX_FIELDS_PER_RECORD, MAX_NESTING_DEPTH
from .models import InertFlagKind, OnboardingErrorCode, PrimitiveType, SampleFormat
from .text import FlagCounter, check_value, infer_text_type

SAFE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}")


class FormatLimitError(Exception):
    def __init__(self, code: OnboardingErrorCode, line: int | None) -> None:
        super().__init__(code.value)
        self.code = code
        self.line = line


@dataclass(frozen=True)
class Observation:
    name: str
    ptype: PrimitiveType
    length: int


@dataclass
class FormatOutcome:
    format: SampleFormat
    examined: int = 0
    conforming: int = 0
    sniffed_failures: int = 0
    min_examined: int = 1
    error_code: OnboardingErrorCode | None = None
    error_line: int | None = None
    records: list[list[Observation]] = field(default_factory=list)
    flags: FlagCounter = field(default_factory=FlagCounter)

    def sniff_failure(self, code: OnboardingErrorCode, line: int) -> None:
        self.sniffed_failures += 1
        if self.error_code is None:
            self.error_code, self.error_line = code, line

    def confidence(self) -> float:
        if self.examined < self.min_examined or self.examined == 0:
            return 0.0
        return round(self.conforming / self.examined, 4)


class _Record:
    def __init__(self, line: int, flags: FlagCounter) -> None:
        self.line = line
        self.flags = flags
        self.observations: list[Observation] = []
        self.names: set[str] = set()

    def name(self, raw: str) -> str:
        if len(raw) > MAX_FIELD_NAME_LENGTH:
            raise FormatLimitError(OnboardingErrorCode.FIELD_NAME_TOO_LONG, self.line)
        if SAFE_NAME.fullmatch(raw):
            return raw
        self.flags.add(InertFlagKind.UNSAFE_FIELD_NAME, self.line)
        return "unsafe_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]

    def add(self, name: str, ptype: PrimitiveType, length: int = 0) -> None:
        if name not in self.names:
            if len(self.names) >= MAX_FIELDS_PER_RECORD:
                raise FormatLimitError(OnboardingErrorCode.TOO_MANY_FIELDS, self.line)
            self.names.add(name)
        self.observations.append(Observation(name, ptype, length))

    def add_text(self, name: str, value: str | None, *, typed: bool = False) -> None:
        if value is None:
            self.add(name, PrimitiveType.NULL)
            return
        check_value(value, self.line, self.flags)
        ptype = PrimitiveType.STRING if typed or not value else infer_text_type(value)
        self.add(name, ptype, len(value))


# --- JSON ---------------------------------------------------------------------------------------

_INVALID = object()


def _json_depth(lines: tuple[str, ...], first: int = 1) -> tuple[int, int | None]:
    """Bracket depth outside strings, computed without parsing. JSON strings never span lines."""

    depth = deepest = 0
    exceeded: int | None = None
    for number, line in enumerate(lines, start=first):
        in_string = escaped = False
        for char in line:
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char in "{[":
                depth += 1
                deepest = max(deepest, depth)
                if depth > MAX_NESTING_DEPTH and exceeded is None:
                    exceeded = number
            elif char in "}]":
                depth -= 1
    return deepest, exceeded


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(_name: str) -> object:
    raise ValueError("non-finite number")


def _load_json(text: str) -> object:
    try:
        return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return _INVALID


def _observe_json(record: _Record, path: str, value: object) -> None:
    if isinstance(value, dict):
        if not value and path:
            record.add(path, PrimitiveType.OBJECT)
        for key, item in value.items():
            name = record.name(str(key))
            _observe_json(record, f"{path}.{name}" if path else name, item)
    elif isinstance(value, list):
        if not value:
            record.add(path, PrimitiveType.ARRAY)
        for item in value:
            _observe_json(record, f"{path}[]", item)
    elif value is None:
        record.add(path, PrimitiveType.NULL)
    elif isinstance(value, bool):
        record.add(path, PrimitiveType.BOOLEAN)
    elif isinstance(value, int):
        record.add(path, PrimitiveType.INTEGER)
    elif isinstance(value, float):
        record.add(path, PrimitiveType.NUMBER)
    else:
        record.add_text(path, str(value), typed=True)


def _has_surrogate(value: object) -> bool:
    """True when a key or string holds an unpaired surrogate (only reachable via JSON escapes)."""

    if isinstance(value, str):
        return any(0xD800 <= ord(char) <= 0xDFFF for char in value)
    if isinstance(value, dict):
        return any(_has_surrogate(key) or _has_surrogate(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_has_surrogate(item) for item in value)
    return False


def _json_record(out: FormatOutcome, value: object, line: int) -> None:
    if value is _INVALID:
        out.sniff_failure(OnboardingErrorCode.MALFORMED_RECORD, line)
    elif _has_surrogate(value):
        out.sniff_failure(OnboardingErrorCode.INVALID_UNICODE_ESCAPE, line)
    elif not isinstance(value, dict):
        out.sniff_failure(OnboardingErrorCode.UNSUPPORTED_STRUCTURE, line)
    else:
        record = _Record(line, out.flags)
        _observe_json(record, "", value)
        out.records.append(record.observations)
        out.conforming += 1


def parse_json_object(lines: tuple[str, ...]) -> FormatOutcome:
    out = FormatOutcome(SampleFormat.JSON_OBJECT, examined=1)
    first = next(n for n, line in enumerate(lines, start=1) if line.strip())
    text = "\n".join(lines)
    if not text.lstrip().startswith(("{", "[")):
        return out
    _, exceeded = _json_depth(lines)
    if exceeded is not None:
        raise FormatLimitError(OnboardingErrorCode.NESTING_TOO_DEEP, exceeded)
    _json_record(out, _load_json(text), first)
    return out


def parse_ndjson(lines: tuple[str, ...]) -> FormatOutcome:
    out = FormatOutcome(SampleFormat.NDJSON, min_examined=2)
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        out.examined += 1
        if not stripped.startswith(("{", "[")):
            continue
        _, exceeded = _json_depth((line,), number)
        if exceeded is not None:
            raise FormatLimitError(OnboardingErrorCode.NESTING_TOO_DEEP, exceeded)
        _json_record(out, _load_json(stripped), number)
    return out


# --- CSV ----------------------------------------------------------------------------------------


def _csv_cells(line: str) -> list[str] | None:
    try:
        return next(csv.reader([line], strict=True))
    except (csv.Error, StopIteration):
        return None


def parse_csv(lines: tuple[str, ...]) -> FormatOutcome:
    """Header row required; one physical line per record (embedded newlines are not accepted)."""

    out = FormatOutcome(SampleFormat.CSV)
    rows = [(n, line) for n, line in enumerate(lines, start=1) if line.strip()]
    if not rows:
        return out
    header_line, header_text = rows[0]
    header = _csv_cells(header_text)
    if header is None or len(header) < 2:
        return out
    names = [cell.strip() for cell in header]
    if len(set(names)) != len(names) or not all(SAFE_NAME.fullmatch(name) for name in names):
        return out
    if len(names) > MAX_FIELDS_PER_RECORD:
        raise FormatLimitError(OnboardingErrorCode.TOO_MANY_FIELDS, header_line)
    for number, line in rows[1:]:
        out.examined += 1
        cells = _csv_cells(line)
        if cells is None or len(cells) != len(names):
            out.sniff_failure(OnboardingErrorCode.MALFORMED_RECORD, number)
            continue
        record = _Record(number, out.flags)
        for name, cell in zip(names, cells, strict=True):
            record.add_text(name, cell)
        out.records.append(record.observations)
        out.conforming += 1
    return out


# --- syslog -------------------------------------------------------------------------------------

_PRINT = r"[!-~]"
_SYSLOG_5424 = re.compile(
    rf"<(?P<pri>0|[1-9]\d{{0,2}})>(?P<version>[1-9]\d?) (?P<ts>{_PRINT}+) "
    rf"(?P<host>{_PRINT}{{1,255}}) (?P<app>{_PRINT}{{1,48}}) (?P<procid>{_PRINT}{{1,128}}) "
    rf"(?P<msgid>{_PRINT}{{1,32}}) (?P<rest>.*)"
)
_RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_SYSLOG_3164 = re.compile(
    r"<(?P<pri>0|[1-9]\d{0,2})>(?P<mon>[A-Z][a-z]{2}) (?P<day>[ 1-3]\d) "
    rf"(?P<h>\d{{2}}):(?P<m>\d{{2}}):(?P<s>\d{{2}}) (?P<host>{_PRINT}{{1,255}}) (?P<msg>.*)"
)
_TAG = re.compile(r"(?P<tag>[A-Za-z0-9_./-]{1,32})(?:\[(?P<procid>\d{1,10})\])?: ?(?P<msg>.*)")
_SNIFF_5424 = re.compile(r"<\d{1,3}>\d")
_SNIFF_3164 = re.compile(r"<\d{1,3}>[A-Za-z]")


def _nil(value: str) -> str | None:
    return None if value == "-" else value


def _sd_name(text: str, index: int) -> int | None:
    """SD-NAME: 1-32 PRINTUSASCII characters except '=', SP, ']' and '"'. Returns the end index."""

    cursor = index
    while cursor < len(text) and 33 <= ord(text[cursor]) <= 126 and text[cursor] not in '="]':
        cursor += 1
    return cursor if 1 <= cursor - index <= 32 else None


def _structured_data(rest: str) -> tuple[int, str] | None:
    """Validate RFC 5424 STRUCTURED-DATA and return (element count, remainder) or None.

    SD-ELEMENT = "[" SD-ID *(SP PARAM-NAME "=" DQUOTE PARAM-VALUE DQUOTE) "]"; inside a
    PARAM-VALUE, '"', '\\' and ']' must be escaped with a backslash. '-' is the nil value.
    """

    if rest == "-" or rest.startswith("- "):
        return 0, rest[1:]
    index = count = 0
    length = len(rest)
    while index < length and rest[index] == "[":
        cursor = _sd_name(rest, index + 1)  # SD-ID
        if cursor is None:
            return None
        while cursor < length and rest[cursor] == " ":
            name_end = _sd_name(rest, cursor + 1)  # PARAM-NAME
            if name_end is None or rest[name_end : name_end + 2] != '="':
                return None
            cursor = name_end + 2
            while True:
                if cursor >= length:
                    return None
                char = rest[cursor]
                if char == "\\" and cursor + 1 < length and rest[cursor + 1] in '"\\]':
                    cursor += 2
                    continue
                if char == '"':
                    break
                if char == "]":
                    return None  # unescaped ']' inside a PARAM-VALUE
                cursor += 1
            cursor += 1
        if cursor >= length or rest[cursor] != "]":
            return None
        count += 1
        index = cursor + 1
    if count == 0:
        return None
    return count, rest[index:]


def _valid_rfc3339(value: str) -> bool:
    if not _RFC3339.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def parse_syslog_5424(lines: tuple[str, ...]) -> FormatOutcome:
    out = FormatOutcome(SampleFormat.SYSLOG_RFC5424)
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        out.examined += 1
        if not _SNIFF_5424.match(line):
            continue
        match = _SYSLOG_5424.fullmatch(line)
        sd = _structured_data(match["rest"]) if match else None
        if (
            match is None
            or sd is None
            or int(match["pri"]) > 191
            or (match["ts"] != "-" and not _valid_rfc3339(match["ts"]))
            or (sd[1] and not sd[1].startswith(" "))
        ):
            out.sniff_failure(OnboardingErrorCode.MALFORMED_RECORD, number)
            continue
        record = _Record(number, out.flags)
        record.add("facility", PrimitiveType.INTEGER)
        record.add("severity", PrimitiveType.INTEGER)
        record.add("version", PrimitiveType.INTEGER)
        record.add_text("timestamp", _nil(match["ts"]), typed=True)
        for name in ("host", "app", "procid", "msgid"):
            label = {"host": "hostname", "app": "app_name"}.get(name, name)
            record.add_text(label, _nil(match[name]), typed=True)
        record.add("structured_data_elements", PrimitiveType.INTEGER)
        record.add_text("message", sd[1][1:] if sd[1] else None, typed=True)
        out.records.append(record.observations)
        out.conforming += 1
    return out


def parse_syslog_3164(lines: tuple[str, ...]) -> FormatOutcome:
    out = FormatOutcome(SampleFormat.SYSLOG_RFC3164)
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        out.examined += 1
        if not _SNIFF_3164.match(line):
            continue
        match = _SYSLOG_3164.fullmatch(line)
        if (
            match is None
            or int(match["pri"]) > 191
            or match["mon"] not in _MONTHS
            or not 1 <= int(match["day"]) <= 31
            or int(match["h"]) > 23
            or int(match["m"]) > 59
            or int(match["s"]) > 59
        ):
            out.sniff_failure(OnboardingErrorCode.MALFORMED_RECORD, number)
            continue
        record = _Record(number, out.flags)
        record.add("facility", PrimitiveType.INTEGER)
        record.add("severity", PrimitiveType.INTEGER)
        # RFC 3164 timestamps carry no year or zone; kept as an unresolved string.
        record.add("timestamp", PrimitiveType.STRING, 15)
        record.add_text("hostname", match["host"], typed=True)
        tag = _TAG.fullmatch(match["msg"])
        record.add_text("tag", tag["tag"] if tag else None, typed=True)
        record.add_text("procid", tag["procid"] if tag else None, typed=True)
        record.add_text("message", tag["msg"] if tag else match["msg"], typed=True)
        out.records.append(record.observations)
        out.conforming += 1
    return out


# --- key=value ----------------------------------------------------------------------------------

_KV_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_KV_SNIFF = re.compile(r"\s*[A-Za-z_][A-Za-z0-9_.-]*=")


def _kv_pairs(line: str) -> list[tuple[str, str]] | None:
    """Whitespace-separated key=value or key="quoted value"; the whole line must tokenize."""

    pairs: list[tuple[str, str]] = []
    index, length = 0, len(line)
    while True:
        while index < length and line[index] in " \t":
            index += 1
        if index >= length:
            return pairs
        key = _KV_KEY.match(line, index)
        if key is None or key.end() >= length or line[key.end()] != "=":
            return None
        index = key.end() + 1
        if index < length and line[index] == '"':
            cursor, chars = index + 1, []
            while cursor < length:
                char = line[cursor]
                if char == "\\" and cursor + 1 < length and line[cursor + 1] in '"\\':
                    chars.append(line[cursor + 1])
                    cursor += 2
                    continue
                if char == '"':
                    break
                chars.append(char)
                cursor += 1
            else:
                return None
            value, index = "".join(chars), cursor + 1
        else:
            cursor = index
            while cursor < length and line[cursor] not in ' \t"=':
                cursor += 1
            value, index = line[index:cursor], cursor
        if index < length and line[index] not in " \t":
            return None
        pairs.append((key.group(), value))


def parse_key_value(lines: tuple[str, ...]) -> FormatOutcome:
    out = FormatOutcome(SampleFormat.KEY_VALUE)
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        out.examined += 1
        if not _KV_SNIFF.match(line):
            continue
        pairs = _kv_pairs(line)
        if pairs is None or len(pairs) < 2:
            out.sniff_failure(OnboardingErrorCode.MALFORMED_RECORD, number)
            continue
        if any(len(key) > MAX_FIELD_NAME_LENGTH for key, _ in pairs):
            raise FormatLimitError(OnboardingErrorCode.FIELD_NAME_TOO_LONG, number)
        if len(pairs) > MAX_FIELDS_PER_RECORD:
            raise FormatLimitError(OnboardingErrorCode.TOO_MANY_FIELDS, number)
        if len({key for key, _ in pairs}) != len(pairs):
            out.sniff_failure(OnboardingErrorCode.MALFORMED_RECORD, number)
            continue
        record = _Record(number, out.flags)
        for key, value in pairs:
            record.add_text(record.name(key), value)
        out.records.append(record.observations)
        out.conforming += 1
    return out


PARSERS: tuple[tuple[SampleFormat, Callable[[tuple[str, ...]], FormatOutcome]], ...] = (
    (SampleFormat.JSON_OBJECT, parse_json_object),
    (SampleFormat.NDJSON, parse_ndjson),
    (SampleFormat.CSV, parse_csv),
    (SampleFormat.SYSLOG_RFC5424, parse_syslog_5424),
    (SampleFormat.SYSLOG_RFC3164, parse_syslog_3164),
    (SampleFormat.KEY_VALUE, parse_key_value),
)
