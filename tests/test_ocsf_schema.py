"""G0-05 targeted OCSF 1.10.0 subset: integrity and bounded validation (synthetic only)."""

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from cdos.schema.ocsf import (
    IssueCode,
    OcsfSchema,
    SchemaIntegrityError,
    load_ocsf_schema,
    validate_event,
)

SUBSET = Path(__file__).resolve().parent.parent / "schemas" / "ocsf" / "1.10.0"
PINNED_COMMIT = "2d209039d9c476ab76e83fb58b6f99374d40a994"
PINNED_ARCHIVE = "59d2ca6f6419fb92d0521e9c188350ace7a9819e1d757854bc17352930f4f8db"


def network_event() -> dict[str, Any]:
    return {
        "activity_id": 6,
        "category_uid": 4,
        "class_uid": 4001,
        "type_uid": 400106,
        "severity_id": 1,
        "time": 1797292800000,
        "metadata": {
            "version": "1.10.0",
            "product": {"name": "CDOS synthetic sensor", "vendor_name": "CDOS"},
        },
        "src_endpoint": {"ip": "192.0.2.10", "port": 49152},
        "dst_endpoint": {"ip": "198.51.100.20", "port": 443},
        "connection_info": {"protocol_num": 6, "direction_id": 2},
        "traffic": {"bytes_in": 1024, "bytes_out": 512},
    }


def codes(event: object, **kwargs: Any) -> set[tuple[IssueCode, str]]:
    return {(issue.code, issue.path) for issue in validate_event(event, **kwargs).errors}


def test_manifest_pins_source_and_matches_every_file_digest() -> None:
    manifest = json.loads((SUBSET / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["commit"] == PINNED_COMMIT
    assert manifest["archive_sha256"] == PINNED_ARCHIVE
    assert manifest["license"] == "Apache-2.0"
    assert manifest["classes"] == {
        "network_activity": 4001,
        "authentication": 3002,
        "api_activity": 6003,
    }
    assert manifest["ai_activity_class"] is None
    on_disk = {
        str(path.relative_to(SUBSET))
        for path in SUBSET.rglob("*")
        if path.is_file() and path.name != "manifest.json"
    }
    assert set(manifest["files"]) == on_disk
    for relative, digest in manifest["files"].items():
        assert hashlib.sha256((SUBSET / relative).read_bytes()).hexdigest() == digest
    assert "Apache License" in (SUBSET / "LICENSE").read_text(encoding="utf-8")
    assert PINNED_COMMIT in (SUBSET / "NOTICE").read_text(encoding="utf-8")


def test_altered_subset_is_rejected(tmp_path: Path) -> None:
    for path in SUBSET.rglob("*"):
        if path.is_file():
            target = tmp_path / path.relative_to(SUBSET)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
    OcsfSchema(tmp_path)
    (tmp_path / "types.json").write_text("{}", encoding="utf-8")
    with pytest.raises(SchemaIntegrityError, match="digest mismatch"):
        OcsfSchema(tmp_path)


def test_loaded_subset_exposes_only_targeted_classes() -> None:
    assert load_ocsf_schema().class_names == ("api_activity", "authentication", "network_activity")


def test_valid_synthetic_network_activity_passes() -> None:
    result = validate_event(network_event(), class_name="network_activity")
    assert result.conforms and result.fully_mapped
    assert (result.class_name, result.class_uid) == ("network_activity", 4001)


def test_missing_required_attributes_fail() -> None:
    event = network_event()
    del event["time"]
    del event["metadata"]["product"]
    assert codes(event) == {
        (IssueCode.MISSING_REQUIRED, "time"),
        (IssueCode.MISSING_REQUIRED, "metadata.product"),
    }


def test_profile_attributes_are_required_only_when_profile_declared() -> None:
    event = network_event()
    event["metadata"]["profiles"] = ["cloud"]
    assert codes(event) == {(IssueCode.MISSING_REQUIRED, "cloud")}


def test_wrong_types_and_formats_fail() -> None:
    event = network_event()
    event["time"] = "yesterday"
    event["severity_id"] = True
    event["src_endpoint"]["ip"] = "not-an-ip"
    event["dst_endpoint"]["port"] = 70000
    event["traffic"] = [1, 2]
    assert codes(event) == {
        (IssueCode.WRONG_TYPE, "time"),
        (IssueCode.WRONG_TYPE, "severity_id"),
        (IssueCode.INVALID_FORMAT, "src_endpoint.ip"),
        (IssueCode.OUT_OF_RANGE, "dst_endpoint.port"),
        (IssueCode.WRONG_TYPE, "traffic"),
    }


def test_bad_enum_values_fail() -> None:
    event = network_event()
    event["severity_id"] = 42
    event["connection_info"]["direction_id"] = 77
    assert codes(event) == {
        (IssueCode.INVALID_ENUM, "severity_id"),
        (IssueCode.INVALID_ENUM, "connection_info.direction_id"),
    }


def test_class_category_and_type_mismatches_fail() -> None:
    event = network_event()
    event["category_uid"] = 3
    event["type_uid"] = 400101
    assert codes(event, class_name="authentication") == {
        (IssueCode.CLASS_MISMATCH, "class_uid"),
        (IssueCode.CATEGORY_MISMATCH, "category_uid"),
        (IssueCode.TYPE_UID_MISMATCH, "type_uid"),
    }


@pytest.mark.parametrize("class_uid", [4002, 0, "4001", True, None])
def test_unknown_class_fails(class_uid: object) -> None:
    event = network_event()
    event["class_uid"] = class_uid
    result = validate_event(event)
    assert result.error_codes == (IssueCode.UNKNOWN_CLASS,)
    assert result.class_name is None


def test_unknown_class_name_and_non_object_fail() -> None:
    assert validate_event(network_event(), class_name="ai_activity").error_codes == (
        IssueCode.UNKNOWN_CLASS,
    )
    assert validate_event([network_event()]).error_codes == (IssueCode.NOT_AN_OBJECT,)


def test_excessive_nesting_fails() -> None:
    event = network_event()
    proxy: dict[str, Any] = {"ip": "192.0.2.30"}
    event["proxy"] = proxy
    for _ in range(12):
        proxy["proxy_endpoint"] = {"ip": "192.0.2.30"}
        proxy = proxy["proxy_endpoint"]
    result = validate_event(event, max_depth=8)
    assert result.error_codes == (IssueCode.MAX_DEPTH_EXCEEDED,)
    assert result.errors[0].path == "proxy" + ".proxy_endpoint" * 8


def test_unknown_attributes_are_reported_as_unmapped() -> None:
    event = network_event()
    event["vendor_blob"] = {"secretless": "synthetic"}
    event["src_endpoint"]["rack"] = "A1"
    event["unmapped"] = {"source_field": "synthetic"}
    result = validate_event(event)
    assert result.conforms
    assert not result.fully_mapped
    assert result.unmapped == ("src_endpoint.rack", "vendor_blob")


def test_authentication_and_api_activity_rules_apply() -> None:
    base = copy.deepcopy(network_event())
    for key in ("src_endpoint", "connection_info", "traffic"):
        base.pop(key)
    auth = {**base, "class_uid": 3002, "category_uid": 3, "activity_id": 1, "type_uid": 300201}
    assert codes(auth) == {
        (IssueCode.MISSING_REQUIRED, "user"),
    }
    api = {**base, "class_uid": 6003, "category_uid": 6, "activity_id": 2, "type_uid": 600302}
    api.pop("dst_endpoint")
    assert codes(api) == {
        (IssueCode.MISSING_REQUIRED, "actor"),
        (IssueCode.MISSING_REQUIRED, "api"),
        (IssueCode.MISSING_REQUIRED, "src_endpoint"),
    }
