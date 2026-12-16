"""V17/G0-07: pinned NIST AI RMF 1.0 and AI 600-1 identifier catalogs (AI-002, REG-10).

Identifiers only, extracted from digest-pinned official PDFs; a mapping to an identifier that
matches the pattern but is not published is refused. Synthetic mapping inputs only.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from collections import Counter
from importlib.resources import files
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from cdos.ai_assurance.frameworks import (
    IDENTIFIERS_FILE,
    IDENTIFIERS_SHA256,
    AIFrameworkError,
    AIFrameworkErrorCode,
    AIFrameworkMappingSet,
    load_candidate_ai_mapping,
    load_identifier_catalogs,
    parse_identifier_catalogs,
    seal_mapping,
    validate_ai_mapping,
)

ROOT = Path(__file__).resolve().parents[1]
RAW = files("cdos.ai_assurance").joinpath("data", IDENTIFIERS_FILE).read_bytes()


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "ai_framework_import", ROOT / "scripts" / "ai_framework_import.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["ai_framework_import"] = module
    spec.loader.exec_module(module)
    return module


importer = _script()


def test_packaged_catalogs_are_pinned_and_complete() -> None:
    assert hashlib.sha256(RAW).hexdigest() == IDENTIFIERS_SHA256
    catalogs = load_identifier_catalogs()
    rmf = catalogs.for_framework("nist-ai-rmf")
    gai = catalogs.for_framework("nist-ai-600-1")
    assert rmf is not None and gai is not None
    # AI RMF 1.0 core: 72 subcategories across the four functions.
    assert Counter(i.split("-")[0] for i in rmf.identifiers) == {
        "GOVERN": 19,
        "MAP": 18,
        "MEASURE": 22,
        "MANAGE": 13,
    }
    assert len(gai.identifiers) == 213
    families = {"GV": "GOVERN", "MP": "MAP", "MS": "MEASURE", "MG": "MANAGE"}
    for action in gai.identifiers:
        family, sub, _ = action.split("-")
        assert f"{families[family]}-{sub}" in rmf.identifiers
    # The one official misprint is recorded, not silently fixed.
    assert [(n.source_text, n.identifier) for n in gai.normalizations] == [
        ("GV4.3--001", "GV-4.3-001")
    ]
    for catalog, digest in (
        (rmf, importer.SOURCES["nist-ai-rmf"]),
        (gai, importer.SOURCES["nist-ai-600-1"]),
    ):
        assert catalog.source_sha256 == digest["source_sha256"]
        assert catalog.source_url.startswith("https://nvlpubs.nist.gov/")
        assert "17 U.S.C. 105" in catalog.rights_note


def _mapping(identifier: str, framework: str = "nist-ai-rmf", edition: str = "1.0") -> Any:
    base = load_candidate_ai_mapping().model_dump(mode="json", by_alias=True)
    base["frameworks"] = {framework: edition}
    base["entries"] = [
        dict(base["entries"][0], refs=[{"framework_id": framework, "identifier": identifier}])
    ]
    return seal_mapping(AIFrameworkMappingSet.model_validate(base))


@pytest.mark.parametrize(
    ("identifier", "framework", "edition"),
    [("GOVERN-1.9", "nist-ai-rmf", "1.0"), ("MEASURE-2.14", "nist-ai-rmf", "1.0"),
     ("GV-4.3-099", "nist-ai-600-1", "600-1"), ("MG-4.4-001", "nist-ai-600-1", "600-1")],
)  # fmt: skip
def test_pattern_valid_but_unpublished_identifiers_are_refused(
    identifier: str, framework: str, edition: str
) -> None:
    with pytest.raises(AIFrameworkError) as error:
        validate_ai_mapping(_mapping(identifier, framework, edition))
    assert error.value.code is AIFrameworkErrorCode.IDENTIFIER_NOT_IN_CATALOG


@pytest.mark.parametrize(
    ("identifier", "framework", "edition"),
    [("MEASURE-2.13", "nist-ai-rmf", "1.0"), ("GV-4.3-001", "nist-ai-600-1", "600-1")],
)
def test_published_identifiers_are_accepted(identifier: str, framework: str, edition: str) -> None:
    validate_ai_mapping(_mapping(identifier, framework, edition))


def test_packaged_candidate_mapping_uses_only_published_identifiers() -> None:
    validate_ai_mapping(load_candidate_ai_mapping())


def _catalog(**changes: Any) -> bytes:
    data = json.loads(RAW)
    data["catalogs"][0].update(changes)
    return json.dumps(data).encode()


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"edition": "2.0"}, AIFrameworkErrorCode.EDITION_NOT_PINNED),
        ({"framework_id": "nist-ai-rmf-2-draft", "edition": "2.0-draft"},
         AIFrameworkErrorCode.REGISTER_INVALID),
        ({"framework_id": "iso-iec-42001", "edition": "2023"},
         AIFrameworkErrorCode.REGISTER_INVALID),
        ({"source_url": "https://example.com/NIST.AI.100-1.pdf"},
         AIFrameworkErrorCode.REGISTER_INVALID),
        ({"source_url": "http://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf"},
         AIFrameworkErrorCode.REGISTER_INVALID),
        ({"identifier_count": 71}, AIFrameworkErrorCode.REGISTER_INVALID),
        ({"identifiers": ["GOVERN-1.1", "GOVERN-1.1"], "identifier_count": 2},
         AIFrameworkErrorCode.REGISTER_INVALID),
        ({"identifiers": ["GOVERN-9.1"], "identifier_count": 1},
         AIFrameworkErrorCode.IDENTIFIER_INVALID),
        ({"retrieved_on": "2022-12-31"}, AIFrameworkErrorCode.REGISTER_INVALID),
        ({"framework_text": "copied wording"}, AIFrameworkErrorCode.REGISTER_INVALID),
    ],
)  # fmt: skip
def test_catalog_validation_rejects_bad_catalogs(
    changes: dict[str, Any], code: AIFrameworkErrorCode
) -> None:
    with pytest.raises(AIFrameworkError) as error:
        parse_identifier_catalogs(_catalog(**changes))
    assert error.value.code is code


def test_importer_refuses_unpinned_pdfs_and_extracts_only_identifiers(tmp_path: Path) -> None:
    fake = tmp_path / "fake.pdf"
    fake.write_bytes(b"%PDF-1.7 synthetic")
    with pytest.raises(importer.ImportError_):
        importer._verify(fake, "nist-ai-rmf")
    text = "GOVERN 1.1: text MAP 1.2 MAP 1.1 GOVERN 1.1 GOVERN 1.10"
    assert importer.rmf_identifiers(text) == ["GOVERN-1.1", "GOVERN-1.10", "MAP-1.1", "MAP-1.2"]
    ids, notes = importer.gai_identifiers(
        "GV4.3--001 GV-4.3-002 MP-1.1-001", {"GOVERN-4.3", "MAP-1.1"}
    )
    assert ids == ["GV-4.3-001", "GV-4.3-002", "MP-1.1-001"] and len(notes) == 1
    with pytest.raises(importer.ImportError_):
        importer.gai_identifiers("MS-6.9-001", {"GOVERN-4.3"})
    with pytest.raises(importer.ImportError_):
        importer._contiguous(["GOVERN-1.1", "GOVERN-1.3"], 2)
    args = argparse.Namespace(rmf_pdf=fake, rmf_text=fake, gai_pdf=fake, gai_text=fake,
                              retrieved="2026-12-16", out=tmp_path / "out.json")  # fmt: skip
    with pytest.raises(importer.ImportError_):
        importer.build(args)
