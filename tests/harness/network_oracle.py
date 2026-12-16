"""Independent reference oracle for the synthetic F01 network-traffic record contract.

This is a test oracle for the ENG-009 harness, not the product evaluator. It does not implement
an OCSF mapping (ENG-013) or telemetry health assessment (ENG-014). It classifies each synthetic
record, preserves observer/participant/translation roles separately, and simulates bounded query
states so expected-output files can be checked deterministically.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid5

from cdos.domain.identity import TenantResource
from cdos.identity.development import IdentityError
from cdos.policy.engine import PolicyRequest, authorize

from .identities import HARNESS_NAMESPACE, IdentityHarness
from .manifests import FixtureManifest, LoadedFixture, QueryCase

ORACLE_VERSION = "f01-reference-oracle-v1"
KNOWN_FIELDS = frozenset(
    {
        "record_id",
        "event_time",
        "receipt_time",
        "observer",
        "storage",
        "src",
        "dst",
        "nat",
        "protocol",
        "action",
        "bytes_in",
        "bytes_out",
    }
)
REQUIRED_PATHS: tuple[tuple[str, str], ...] = (
    ("observer", "observer_id"),
    ("src", "ip"),
    ("dst", "ip"),
)
OPTIONAL_NULLABLE = ("nat", "receipt_time", "storage")


def format_utc(value: datetime) -> str:
    value = value.astimezone(UTC)
    return f"{value:%Y-%m-%dT%H:%M:%S}.{value.microsecond // 1000:03d}Z"


def _offset(value: datetime) -> str:
    offset = value.utcoffset() or timedelta(0)
    sign = "-" if offset < timedelta(0) else "+"
    minutes = abs(int(offset.total_seconds())) // 60
    return f"{sign}{minutes // 60:02d}:{minutes % 60:02d}"


def _parse_time(raw: object, pointer: str, defects: list[str]) -> datetime | None:
    if not isinstance(raw, str):
        defects.append(f"invalid_timestamp:{pointer}")
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        defects.append(f"invalid_timestamp:{pointer}")
        return None
    if parsed.tzinfo is None:
        defects.append(f"ambiguous_timezone:{pointer}")
        return None
    return parsed


def _get(record: Mapping[str, Any], parent: str, child: str) -> object:
    container = record.get(parent)
    return container.get(child) if isinstance(container, Mapping) else None


def classify_record(record: Mapping[str, Any], manifest: FixtureManifest) -> dict[str, Any]:
    defects: list[str] = []
    event_raw = record.get("event_time")
    event_time = _parse_time(event_raw, "/event_time", defects) if event_raw is not None else None
    if event_raw is None:
        defects.append("missing_required:/event_time")
    receipt_time = None
    if record.get("receipt_time") is not None:
        receipt_time = _parse_time(record["receipt_time"], "/receipt_time", defects)

    for parent, child in REQUIRED_PATHS:
        value = _get(record, parent, child)
        pointer = f"/{parent}/{child}"
        if value is None or value == "":
            defects.append(f"missing_required:{pointer}")
        elif child == "ip":
            try:
                ipaddress.ip_address(str(value))
            except ValueError:
                defects.append(f"invalid_address:{pointer}")

    nat = record.get("nat")
    for key in ("src_ip", "dst_ip"):
        value = nat.get(key) if isinstance(nat, Mapping) else None
        if value is not None:
            try:
                ipaddress.ip_address(str(value))
            except ValueError:
                defects.append(f"invalid_address:/nat/{key}")

    if defects:
        status = "invalid"
    elif event_time is not None and not (manifest.window.start <= event_time < manifest.window.end):
        status = "out_of_window"
    else:
        status = "valid"

    delay_ms = None
    if event_time is not None and receipt_time is not None:
        delay_ms = int((receipt_time - event_time) / timedelta(milliseconds=1))

    return {
        "record_id": record.get("record_id"),
        "status": status,
        "defects": sorted(defects),
        "null_optional": sorted(k for k in OPTIONAL_NULLABLE if k in record and record[k] is None),
        "unmapped_fields": sorted(set(record) - KNOWN_FIELDS),
        "event_time_utc": format_utc(event_time) if event_time else None,
        "event_time_original_offset": _offset(event_time) if event_time else None,
        "receipt_delay_ms": delay_ms,
        "observer_id": _get(record, "observer", "observer_id"),
        "collector_id": _get(record, "observer", "collector_id"),
        "translated_source_present": isinstance(nat, Mapping) and nat.get("src_ip") is not None,
        "translated_destination_present": isinstance(nat, Mapping)
        and nat.get("dst_ip") is not None,
    }


def run_query_case(classified: Sequence[Mapping[str, Any]], case: QueryCase) -> dict[str, Any]:
    start, end = format_utc(case.window.start), format_utc(case.window.end)
    matched = sum(
        1
        for item in classified
        if item["status"] == "valid" and start <= item["event_time_utc"] < end
    )
    if matched > case.row_limit:
        # A capped selection is partial; the total is unknown, never inferred.
        return {
            "case_id": case.case_id,
            "state": "partial",
            "returned_rows": case.row_limit,
            "matched_rows": None,
        }
    return {
        "case_id": case.case_id,
        "state": "complete",
        "returned_rows": matched,
        "matched_rows": matched,
    }


def run_access_cases(manifest: FixtureManifest, identity: IdentityHarness) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for case in manifest.access_cases:
        try:
            principal = identity.authenticate(case.principal_key)
        except IdentityError as error:
            results.append(
                {"case_id": case.case_id, "decision": "denied", "reason": error.code.value}
            )
            continue
        decision = authorize(
            PolicyRequest(
                principal=principal,
                resource=TenantResource(
                    tenant_id=manifest.tenant_id,
                    resource_id=str(manifest.source_resource_id),
                    resource_type=case.resource_type,
                ),
                operation=case.operation,
            ),
            validator=identity.provider,
            now=identity.clock.now(),
            decision_id=str(
                uuid5(HARNESS_NAMESPACE, f"decision:{manifest.fixture_id}:{case.case_id}")
            ),
        )
        results.append(
            {
                "case_id": case.case_id,
                "decision": "allowed" if decision.allowed else "denied",
                "reason": decision.reason,
            }
        )
    return results


def summarize(fixture: LoadedFixture, identity: IdentityHarness) -> dict[str, Any]:
    manifest = fixture.manifest
    classified = sorted(
        (classify_record(record, manifest) for record in fixture.records),
        key=lambda item: str(item["record_id"]),
    )
    counts = {"invalid": 0, "out_of_window": 0, "valid": 0}
    for item in classified:
        counts[item["status"]] += 1
    return {
        "fixture_id": manifest.fixture_id,
        "oracle_version": ORACLE_VERSION,
        "tenant_id": manifest.tenant_id,
        "reference_clock": format_utc(manifest.reference_clock),
        "window": {
            "start": format_utc(manifest.window.start),
            "end": format_utc(manifest.window.end),
        },
        "record_count": len(classified),
        "status_counts": counts,
        "observers": sorted(
            {str(item["observer_id"]) for item in classified if item["status"] == "valid"}
        ),
        "records": classified,
        "query_cases": [run_query_case(classified, case) for case in manifest.query_cases],
        "access_cases": run_access_cases(manifest, identity),
    }
