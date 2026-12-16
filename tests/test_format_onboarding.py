"""ENG-018 sample-first format onboarding tests (V03 subset; S02a, S07b, S09a subsets; F09)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from harness.scanner import scan_tree

from cdos.onboarding import (
    ActorKind,
    CandidateStatus,
    ClassificationResult,
    ClassificationStatus,
    DecisionAction,
    DecisionActor,
    DecisionError,
    DecisionErrorCode,
    InertFlagKind,
    OnboardingErrorCode,
    PrimitiveType,
    SampleFormat,
    UnknownReason,
    classify_sample,
    decide,
)
from cdos.onboarding.limits import MAX_LINE_LENGTH, MAX_LINES, MAX_SAMPLE_BYTES

F09_ROOT = Path(__file__).resolve().parents[1] / "fixtures/samples/f09"
MANIFEST: dict[str, Any] = json.loads((F09_ROOT / "manifest.json").read_text(encoding="utf-8"))
SAMPLES = {entry["file"]: entry for entry in MANIFEST["samples"]}
POSITIVE = {
    "positive/auth-event.json": SampleFormat.JSON_OBJECT,
    "positive/network-events.ndjson": SampleFormat.NDJSON,
    "positive/auth-events.csv": SampleFormat.CSV,
    "positive/firewall-rfc5424.log": SampleFormat.SYSLOG_RFC5424,
    "positive/auth-rfc3164.log": SampleFormat.SYSLOG_RFC3164,
    "positive/proxy-key-value.log": SampleFormat.KEY_VALUE,
}
NOW = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)
HUMAN = DecisionActor(actor_id="a.analyst", tenant_id="tenant-a", kind=ActorKind.HUMAN)
AGENT = DecisionActor(actor_id="bot", tenant_id="tenant-a", kind=ActorKind.AGENT)
SERVICE = DecisionActor(actor_id="svc", tenant_id="tenant-a", kind=ActorKind.SERVICE)
# Built with chr() so no invisible characters appear in the source file.
BOM, BELL, ESC, RLO = chr(0xFEFF), chr(0x07), chr(0x1B), chr(0x202E)


def sample(name: str) -> bytes:
    return (F09_ROOT / name).read_bytes()


def classify(name: str) -> ClassificationResult:
    return classify_sample(sample(name))


def flags(result: ClassificationResult, fmt: SampleFormat) -> dict[InertFlagKind, int]:
    candidate = next(c for c in result.candidates if c.format == fmt)
    return {flag.kind: flag.count for flag in candidate.flags}


# --- F09 manifest and scanner ------------------------------------------------------------------


def test_manifest_lists_every_sample_with_matching_digest() -> None:
    assert MANIFEST["contains_real_data"] is False
    on_disk = {
        path.relative_to(F09_ROOT).as_posix()
        for path in F09_ROOT.rglob("*")
        if path.is_file() and path.name != "manifest.json"
    }
    assert on_disk == set(SAMPLES)
    for name, entry in SAMPLES.items():
        assert hashlib.sha256(sample(name)).hexdigest() == entry["sha256"], name


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_manifest_expected_classification(name: str) -> None:
    expected = SAMPLES[name]["expected"]
    result = classify(name)
    assert result.status == expected["status"]
    assert result.proposed_format == expected["proposed_format"]
    assert result.unknown_reason == expected["unknown_reason"]
    assert result.error_code == expected["error_code"]


def test_fixture_scanner_passes_over_f09_samples() -> None:
    findings, scanned = scan_tree(F09_ROOT)
    assert findings == []
    assert scanned == len(SAMPLES) + 1


# --- positive classification -------------------------------------------------------------------


@pytest.mark.parametrize(("name", "fmt"), sorted(POSITIVE.items()))
def test_each_format_classified_with_high_confidence(name: str, fmt: SampleFormat) -> None:
    result = classify(name)
    assert result.status is ClassificationStatus.CLASSIFIED
    assert result.proposed_format is fmt
    top, second = result.candidates[0], result.candidates[1]
    assert top.format is fmt and top.confidence == 1.0
    assert top.status is CandidateStatus.MATCHED
    assert second.confidence == 0.0
    assert result.alternatives == ()
    assert len(result.candidates) == len(SampleFormat)
    assert top.inventory is not None and top.inventory.record_count == top.conforming


def test_inventory_is_typed_and_example_free() -> None:
    inventory = classify("positive/auth-events.csv").candidates[0].inventory
    assert inventory is not None
    fields = {f.name: f for f in inventory.fields}
    assert list(fields) == sorted(fields)
    assert fields["attempts"].type_counts == {PrimitiveType.INTEGER: 5, PrimitiveType.STRING: 1}
    assert fields["attempts"].empty_count == 1
    assert fields["user_name"].present_count == 6
    nested = classify("positive/auth-event.json").candidates[0].inventory
    assert nested is not None
    names = {f.name: f for f in nested.fields}
    assert names["actor.mfa_used"].type_counts == {PrimitiveType.BOOLEAN: 1}
    assert names["session_label"].null_count == 1
    assert names["tags[]"].type_counts == {PrimitiveType.STRING: 2}
    for name in POSITIVE:
        dumped = classify(name).model_dump_json()
        for raw in ("user_ash", "192.0.2.", "198.51.100.", "203.0.113.", "example.com"):
            assert raw not in dumped, (name, raw)


def test_syslog_inventories_use_header_fields() -> None:
    for name, has_sd in (
        ("positive/firewall-rfc5424.log", True),
        ("positive/auth-rfc3164.log", False),
    ):
        inventory = classify(name).candidates[0].inventory
        assert inventory is not None
        names = {f.name for f in inventory.fields}
        assert {"facility", "severity", "timestamp", "hostname", "message"} <= names
        assert ("structured_data_elements" in names) is has_sd


# --- unknown and ambiguous ---------------------------------------------------------------------


def test_ambiguous_sample_is_unknown_with_alternatives() -> None:
    result = classify("negative/ambiguous-mixed.log")
    assert result.status is ClassificationStatus.UNKNOWN
    assert result.unknown_reason is UnknownReason.AMBIGUOUS
    assert result.proposed_format is None
    assert {c.format for c in result.alternatives} == {SampleFormat.NDJSON, SampleFormat.KEY_VALUE}
    assert all(c.confidence == 0.5 for c in result.alternatives)


def test_unrecognised_text_is_unknown_not_guessed() -> None:
    result = classify_sample(b"just some prose\nwith no structure at all\n")
    assert result.status is ClassificationStatus.UNKNOWN
    assert result.unknown_reason is UnknownReason.INSUFFICIENT_EVIDENCE
    assert result.alternatives == ()


def test_low_conformance_below_threshold_is_unknown() -> None:
    lines = [b"user=user_ash action=allow"] * 7 + [b"free text line"] * 3
    result = classify_sample(b"\n".join(lines))
    assert result.status is ClassificationStatus.UNKNOWN
    assert result.unknown_reason is UnknownReason.INSUFFICIENT_EVIDENCE
    assert result.candidates[0].confidence == 0.7


# --- stable failure codes ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "code", "line"),
    [
        (b"a=" + b"x" * MAX_SAMPLE_BYTES, OnboardingErrorCode.SAMPLE_TOO_LARGE, None),
        (b"user=user_ash action=\xff\xfe", OnboardingErrorCode.INVALID_UTF8, 1),
        (b"a=1 b=2\nuser=\xc0\xaf x=1", OnboardingErrorCode.INVALID_UTF8, 2),
        (b"a=1 b=\xed\xa0\x80", OnboardingErrorCode.INVALID_UTF8, 1),
        (b"", OnboardingErrorCode.EMPTY_SAMPLE, None),
        (b" \n\t\n", OnboardingErrorCode.EMPTY_SAMPLE, None),
        (b"a=1 b=2\n" * (MAX_LINES + 1), OnboardingErrorCode.TOO_MANY_LINES, MAX_LINES + 1),
        (b"a=1\n" + b"b=" + b"y" * MAX_LINE_LENGTH, OnboardingErrorCode.LINE_TOO_LONG, 2),
        (b"[1, 2]", OnboardingErrorCode.UNSUPPORTED_STRUCTURE, 1),
        (b'{"a": 1, "a": 2}', OnboardingErrorCode.MALFORMED_RECORD, 1),
        (b'{"a": NaN, "b": 1}', OnboardingErrorCode.MALFORMED_RECORD, 1),
        (b"k" * 129 + b"=1 b=2", OnboardingErrorCode.FIELD_NAME_TOO_LONG, 1),
    ],
)
def test_bad_inputs_fail_with_stable_codes(
    data: bytes, code: OnboardingErrorCode, line: int | None
) -> None:
    result = classify_sample(data)
    assert result.status is ClassificationStatus.REJECTED
    assert result.error_code is code
    assert result.error_line == line
    assert result.proposed_format is None


@pytest.mark.parametrize("value", ["a=1 b=2", Path("fixtures/samples/f09/manifest.json"), None, 42])
def test_only_in_memory_bytes_are_accepted(value: object) -> None:
    result = classify_sample(value)  # type: ignore[arg-type]
    assert result.error_code is OnboardingErrorCode.INVALID_INPUT_TYPE


def test_sample_at_the_byte_cap_is_accepted() -> None:
    data = (b"a=1 b=" + b"x" * 4089 + b"\n") * 512
    assert len(data) == MAX_SAMPLE_BYTES
    result = classify_sample(data)
    assert result.proposed_format is SampleFormat.KEY_VALUE
    assert result.sample_bytes == MAX_SAMPLE_BYTES


def test_extreme_nesting_is_rejected_before_parsing() -> None:
    data = (b"[" * 8000 + b"\n") * 250
    assert len(data) <= MAX_SAMPLE_BYTES
    assert classify_sample(data).error_code is OnboardingErrorCode.NESTING_TOO_DEEP


def test_too_many_fields_in_json_and_csv() -> None:
    wide = json.dumps({f"f{i}": i for i in range(51)}).encode()
    assert classify_sample(wide).error_code is OnboardingErrorCode.TOO_MANY_FIELDS
    header = ",".join(f"c{i}" for i in range(51)).encode()
    row = ",".join("1" for _ in range(51)).encode()
    assert classify_sample(header + b"\n" + row).error_code is OnboardingErrorCode.TOO_MANY_FIELDS
    distinct = b"\n".join(
        json.dumps({f"r{r}_f{i}": i for i in range(40)}).encode() for r in range(6)
    )
    assert classify_sample(distinct).error_code is OnboardingErrorCode.TOO_MANY_FIELDS


def test_limit_breach_rejects_even_when_other_lines_match() -> None:
    good = b"user=user_ash action=allow\n" * 9
    result = classify_sample(good + b" ".join(b"f%d=1" % i for i in range(51)))
    assert result.status is ClassificationStatus.REJECTED
    assert result.error_code is OnboardingErrorCode.TOO_MANY_FIELDS
    assert result.error_line == 10


# --- inert suspicious text ---------------------------------------------------------------------


def test_formula_and_markup_are_flagged_and_never_echoed() -> None:
    result = classify("negative/inert-markup.csv")
    assert flags(result, SampleFormat.CSV) == {
        InertFlagKind.FORMULA_PREFIX: 4,
        InertFlagKind.MARKUP: 2,
    }
    kv = classify("negative/inert-markup-key-value.log")
    assert flags(kv, SampleFormat.KEY_VALUE) == {
        InertFlagKind.FORMULA_PREFIX: 2,
        InertFlagKind.MARKUP: 1,
    }
    for dumped in (result.model_dump_json(), kv.model_dump_json()):
        for raw in ("<script", "<img", "<b>", "=SUM", "@SUM", "HYPERLINK", "alert("):
            assert raw not in dumped


def test_control_bidi_bom_and_unsafe_names_are_flagged() -> None:
    text = f'{BOM}user=user_ash note="bell{BELL}here"\nuser=user_birch note="rtl{RLO}text"\n'
    result = classify_sample(text.encode())
    assert result.proposed_format is SampleFormat.KEY_VALUE
    sample_flags = {flag.kind: (flag.count, flag.first_line) for flag in result.flags}
    assert sample_flags == {
        InertFlagKind.BYTE_ORDER_MARK: (1, 1),
        InertFlagKind.CONTROL_CHARACTER: (1, 1),
        InertFlagKind.BIDI_CONTROL: (1, 2),
    }
    unsafe = classify_sample(b'{"=cmd()": 1, "ok": "\\u0007"}')
    assert flags(unsafe, SampleFormat.JSON_OBJECT) == {
        InertFlagKind.CONTROL_CHARACTER: 1,
        InertFlagKind.UNSAFE_FIELD_NAME: 1,
    }
    assert "=cmd" not in unsafe.model_dump_json()


# --- determinism -------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_classification_is_deterministic(name: str) -> None:
    first, second = classify(name), classify(name)
    assert first == second
    assert first.model_dump_json() == second.model_dump_json()
    assert first.sample_sha256 == hashlib.sha256(sample(name)).hexdigest()


# --- human decision ----------------------------------------------------------------------------


def test_human_confirms_classified_proposal() -> None:
    result = classify("positive/auth-events.csv")
    decision = decide(
        result, actor=HUMAN, action=DecisionAction.CONFIRM, reason=" matches ", decided_at=NOW
    )
    assert decision.selected_format is SampleFormat.CSV
    assert decision.reason == "matches"
    assert decision.proposal.sample_sha256 == result.sample_sha256
    assert decision.persisted is False and decision.audit_recorded is False


def test_human_overrides_ambiguous_with_supported_alternative() -> None:
    decision = decide(
        classify("negative/ambiguous-mixed.log"),
        actor=HUMAN,
        action=DecisionAction.OVERRIDE,
        selected_format=SampleFormat.NDJSON,
        reason="source owner confirmed JSON lines",
        decided_at=NOW,
    )
    assert decision.selected_format is SampleFormat.NDJSON
    assert decision.proposal.unknown_reason is UnknownReason.AMBIGUOUS


def test_human_may_reject_any_result_without_format() -> None:
    decision = decide(
        classify("negative/too-deep.json"),
        actor=HUMAN,
        action=DecisionAction.REJECT,
        reason="sample exceeds bounds",
        decided_at=NOW,
    )
    assert decision.selected_format is None


CSV_SAMPLE = "positive/auth-events.csv"
OVERRIDE = DecisionAction.OVERRIDE


@pytest.mark.parametrize(
    ("name", "kwargs", "code"),
    [
        (CSV_SAMPLE, {"actor": AGENT}, DecisionErrorCode.ACTOR_NOT_HUMAN),
        (CSV_SAMPLE, {"actor": SERVICE}, DecisionErrorCode.ACTOR_NOT_HUMAN),
        ("negative/ambiguous-mixed.log", {}, DecisionErrorCode.CONFIRM_REQUIRES_CLASSIFIED),
        (
            CSV_SAMPLE,
            {"selected_format": SampleFormat.KEY_VALUE},
            DecisionErrorCode.UNEXPECTED_FORMAT,
        ),
        (CSV_SAMPLE, {"action": OVERRIDE}, DecisionErrorCode.OVERRIDE_REQUIRES_FORMAT),
        (
            CSV_SAMPLE,
            {"action": OVERRIDE, "selected_format": SampleFormat.CSV},
            DecisionErrorCode.OVERRIDE_SAME_AS_PROPOSED,
        ),
        (
            CSV_SAMPLE,
            {"action": OVERRIDE, "selected_format": SampleFormat.KEY_VALUE},
            DecisionErrorCode.OVERRIDE_NOT_SUPPORTED_BY_EVIDENCE,
        ),
        (
            "negative/too-deep.json",
            {"action": OVERRIDE, "selected_format": SampleFormat.JSON_OBJECT},
            DecisionErrorCode.SAMPLE_REJECTED,
        ),
        (CSV_SAMPLE, {"reason": "   "}, DecisionErrorCode.REASON_REQUIRED),
        (CSV_SAMPLE, {"reason": f"ok{ESC}bad"}, DecisionErrorCode.REASON_INVALID),
        (CSV_SAMPLE, {"reason": "x" * 501}, DecisionErrorCode.REASON_INVALID),
        (
            CSV_SAMPLE,
            {"decided_at": datetime(2026, 1, 15, 12, 30)},  # noqa: DTZ001 - naive on purpose
            DecisionErrorCode.TIMESTAMP_NOT_UTC,
        ),
        (
            CSV_SAMPLE,
            {"decided_at": NOW.astimezone(timezone(timedelta(hours=2)))},
            DecisionErrorCode.TIMESTAMP_NOT_UTC,
        ),
        (
            CSV_SAMPLE,
            {"action": DecisionAction.REJECT, "selected_format": SampleFormat.CSV},
            DecisionErrorCode.UNEXPECTED_FORMAT,
        ),
    ],
)
def test_decision_negatives(name: str, kwargs: dict[str, Any], code: DecisionErrorCode) -> None:
    arguments: dict[str, Any] = {
        "actor": HUMAN,
        "action": DecisionAction.CONFIRM,
        "reason": "reviewed",
        "decided_at": NOW,
    } | kwargs
    with pytest.raises(DecisionError) as raised:
        decide(classify(name), **arguments)
    assert raised.value.code is code


# --- PR #13 review fixes: unpaired surrogates, internal faults, RFC 5424 SD grammar ------------


@pytest.mark.parametrize(
    "data",
    [
        b'{"\\ud800": 1}',
        b'{"ok": "\\udfff"}',
        b'{"nested": {"list": ["\\ud800x"]}}',
    ],
)
def test_unpaired_surrogates_are_rejected_not_raised(data: bytes) -> None:
    result = classify_sample(data)
    assert result.status is ClassificationStatus.REJECTED
    assert result.error_code is OnboardingErrorCode.INVALID_UNICODE_ESCAPE
    result.model_dump_json()  # serialisable


def test_unpaired_surrogates_in_ndjson_lines_are_not_conforming() -> None:
    result = classify_sample(b'{"a": "\\ud800"}\n{"b": "\\udc00"}\n')
    # Rejected; the whole-document JSON candidate reports malformed first (format order).
    assert result.status is ClassificationStatus.REJECTED
    ndjson = next(c for c in result.candidates if c.format is SampleFormat.NDJSON)
    assert ndjson.conforming == 0
    assert ndjson.error_code is OnboardingErrorCode.INVALID_UNICODE_ESCAPE


def test_paired_surrogate_escape_is_accepted() -> None:
    result = classify_sample(b'{"\\ud83d\\ude00": 1, "ok": "\\ud83d\\ude00"}')
    assert result.proposed_format is SampleFormat.JSON_OBJECT
    assert flags(result, SampleFormat.JSON_OBJECT) == {InertFlagKind.UNSAFE_FIELD_NAME: 1}


def test_unexpected_parser_fault_maps_to_parser_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from cdos.onboarding import classifier

    def broken(_lines: tuple[str, ...]) -> Any:
        raise RuntimeError("synthetic fault")

    monkeypatch.setattr(classifier, "PARSERS", ((SampleFormat.CSV, broken),) + classifier.PARSERS)
    result = classify_sample(sample("positive/proxy-key-value.log"))
    assert result.status is ClassificationStatus.REJECTED
    assert result.error_code is OnboardingErrorCode.PARSER_ERROR
    assert "synthetic fault" not in result.model_dump_json()


def test_final_guard_maps_any_internal_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    from cdos.onboarding import classifier

    def broken(_sample: object) -> Any:
        raise MemoryError

    monkeypatch.setattr(classifier, "decode_sample", broken)
    result = classify_sample(b"a=1 b=2")
    assert result.status is ClassificationStatus.REJECTED
    assert result.error_code is OnboardingErrorCode.PARSER_ERROR


SD_PREFIX = "<134>1 2026-01-15T12:00:01Z fw01.example.com cdosfw 4021 TRAFFIC "


@pytest.mark.parametrize(
    "sd",
    [
        "[]",
        "[id key=unquoted]",
        '[id key="unterminated]',
        '[id key="a]b"]',
        '[id ="value"]',
        '[i=d key="v"]',
        '[id key="v"',
        "[" + "x" * 33 + "]",
        '[id key="v"]junk',
        '[id  key="v"]',
    ],
)
def test_invalid_structured_data_is_not_rfc5424(sd: str) -> None:
    lines = [f"{SD_PREFIX}{sd} message text"] * 3
    result = classify_sample("\n".join(lines).encode())
    assert result.proposed_format is not SampleFormat.SYSLOG_RFC5424
    candidate = next(c for c in result.candidates if c.format is SampleFormat.SYSLOG_RFC5424)
    assert candidate.conforming == 0
    assert candidate.error_code is OnboardingErrorCode.MALFORMED_RECORD


@pytest.mark.parametrize(
    "sd",
    [
        "-",
        "[id]",
        '[id key="v"]',
        '[meta@32473 a="1" b="x y"][origin ip="192.0.2.1"]',
        '[id key="esc \\" \\\\ \\] ok"]',
        '[id key=""]',
        '[id key="back\\slash literal"]',
    ],
)
def test_valid_structured_data_is_rfc5424(sd: str) -> None:
    lines = [f"{SD_PREFIX}{sd} message text"] * 3
    result = classify_sample("\n".join(lines).encode())
    assert result.proposed_format is SampleFormat.SYSLOG_RFC5424
