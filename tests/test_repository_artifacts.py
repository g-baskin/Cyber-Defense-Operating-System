import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value: object = json.load(handle)
    assert isinstance(value, dict)
    return value


def test_evidence_sample_matches_schema() -> None:
    schema = load_json(REPOSITORY_ROOT / "evidence/test-manifest.schema.json")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    manifests = sorted((REPOSITORY_ROOT / "evidence/manifests").glob("*.json"))
    assert manifests
    for path in manifests:
        validator.validate(load_json(path))


def test_fixture_manifests_are_synthetic_and_not_claimed_implemented() -> None:
    manifest = load_json(REPOSITORY_ROOT / "fixtures/manifests/network-traffic-v1.json")
    assert manifest["contains_real_data"] is False
    assert manifest["status"] == "design_approved_records_not_implemented"

    # ENG-030/031 implemented F14 records; the design manifest points at the digest-pinned set.
    ai = load_json(REPOSITORY_ROOT / "fixtures/manifests/ai-operation-v1.json")
    assert ai["contains_real_data"] is False
    assert ai["status"] == "synthetic_records_implemented"
    assert ai["implementation"]["independent_review"] == "outstanding"


def test_ocsf_manifest_pins_metadata_and_only_a_targeted_subset() -> None:
    manifest = load_json(REPOSITORY_ROOT / "schemas/ocsf/manifest.json")

    assert len(manifest["commit"]) == 40
    assert len(manifest["archive_sha256"]) == 64
    assert manifest["license"] == "Apache-2.0"
    assert manifest["vendored"] == "targeted_subset"
    subset = load_json(REPOSITORY_ROOT / manifest["subset_path"] / "manifest.json")
    assert subset["commit"] == manifest["commit"]
    assert subset["archive_sha256"] == manifest["archive_sha256"]
