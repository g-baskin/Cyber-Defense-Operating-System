"""Explicit, versioned bridge from fixture adapter rows to the harness native record contract.

The ENG-012 fixture adapter returns flat, dotted field names (``cdos-fixture-network``
capability 1.0.0, candidate profile ``network-traffic`` 1). The approved ENG-013 harness
mapping ``cdos-harness.network-traffic.ocsf-network-activity`` reads the nested native shape
of profile ``cdos-harness.network-traffic`` r1 (the F01 contract). This bridge maps one to
the other, field by field, without inventing values:

- each bridged field moves to exactly one native path (table below);
- a field the row does not carry stays absent, and an explicit null stays null;
- ``record_id`` (required by the profile) is assigned from the row position in the sealed
  batch, ``batch-row-NNNN``; it is a collection-assigned identifier, not a source value;
- fields without a native path are kept under ``collection`` so normalization reports them
  as unmapped rather than dropping them.

``receipt_time`` has no adapter field and is therefore absent (receipt delay is unknown).
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final

from cdos.collection.batch import CollectionBatch
from cdos.evidence.models import sha256_hex

BRIDGE_ID: Final = "cdos.bridge.fixture-network.harness-native"
BRIDGE_VERSION: Final = "1"
SOURCE_CONNECTOR: Final = "cdos-fixture-network"
SOURCE_PROFILE_REF: Final = "network-traffic-1"
TARGET_PROFILE: Final = ("cdos-harness.network-traffic", 1)

FIELD_MAP: Final[Mapping[str, str]] = MappingProxyType(
    {
        "time": "event_time",
        "src_endpoint.ip": "src.ip",
        "src_endpoint.port": "src.port",
        "dst_endpoint.ip": "dst.ip",
        "dst_endpoint.port": "dst.port",
        "connection_info.protocol_name": "protocol",
        "disposition": "action",
        "traffic.bytes_out": "bytes_out",
        "traffic.bytes_in": "bytes_in",
        "observer.name": "observer.observer_id",
    }
)
RECORD_ID_PATH: Final = "record_id"
UNBRIDGED_ROOT: Final = "collection"


class BridgeError(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def bridge_digest() -> str:
    """Digest of the bridge definition, cited with the normalized output."""
    return sha256_hex(
        {
            "bridge_id": BRIDGE_ID,
            "version": BRIDGE_VERSION,
            "source": [SOURCE_CONNECTOR, SOURCE_PROFILE_REF],
            "target": list(TARGET_PROFILE),
            "fields": dict(FIELD_MAP),
            "record_id": "batch-row-{position:04d}",
        }
    )


def _put(record: dict[str, Any], path: str, value: object) -> None:
    parts = path.split(".")
    node = record
    for part in parts[:-1]:
        child = node.setdefault(part, {})
        if not isinstance(child, dict):
            raise BridgeError("path_conflict")
        node = child
    node[parts[-1]] = value


def to_native(batch: CollectionBatch) -> tuple[dict[str, Any], ...]:
    """One native record per stored row, in row order."""
    if batch.connector_id != SOURCE_CONNECTOR or batch.profile_ref != SOURCE_PROFILE_REF:
        raise BridgeError("bridge_not_applicable")
    records: list[dict[str, Any]] = []
    for position, row in enumerate(batch.rows, start=1):
        record: dict[str, Any] = {RECORD_ID_PATH: f"batch-row-{position:04d}"}
        for name in sorted(row.values):
            target = FIELD_MAP.get(name)
            path = target if target is not None else f"{UNBRIDGED_ROOT}.{name}"
            _put(record, path, row.values[name])
        records.append(record)
    return tuple(records)
