"""Pinned NIST control catalog tests (ENG-039, GRC-001, KNOW-001/V12, S10)."""

import hashlib
import json
from importlib.resources import files

import pytest
from pydantic import ValidationError

from cdos.knowledge import controls
from cdos.knowledge.controls import (
    ControlFramework,
    UnknownControlError,
    WithdrawnControlError,
    load_control_catalog,
    verify_packaged_data,
)

DATA = files("cdos.knowledge.controls").joinpath("data")
CSF = ControlFramework.NIST_CSF_2_0
SP = ControlFramework.NIST_SP800_53_R5


def test_packaged_digests_match_code_pins_and_manifest() -> None:
    manifest = verify_packaged_data()
    for fw in ControlFramework:
        entry = manifest["catalogs"][fw.value]
        body = DATA.joinpath(entry["file"]).read_bytes()
        assert hashlib.sha256(body).hexdigest() == controls.OUTPUT_SHA256[fw] == entry["sha256"]
        assert entry["source_sha256"] == controls.SOURCE_SHA256[fw]


def test_tampered_catalog_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    real = controls._read_packaged

    def tampered(name: str) -> bytes:
        body = real(name)
        return (
            body.replace(b"Access Control", b"Access Contro1")
            if name.startswith("nist-sp")
            else body
        )

    monkeypatch.setattr(controls, "_read_packaged", tampered)
    with pytest.raises(controls.ControlIntegrityError) as exc:
        verify_packaged_data()
    assert exc.value.code == "controls.integrity_failure"


def test_versions_pins_and_rights_are_carried() -> None:
    csf, sp = load_control_catalog(CSF), load_control_catalog(SP)
    assert (csf.version, sp.version) == ("2.0", "5.2.0")
    for cat in (csf, sp):
        assert cat.source.commit == controls.SOURCE_COMMIT
        assert cat.rights.status == "public_domain_us_cc0_worldwide"
        assert cat.source.url.startswith("https://raw.githubusercontent.com/usnistgov/")
    assert "NIST" in DATA.joinpath("NOTICE").read_text()


def test_known_ids_and_hierarchy() -> None:
    csf, sp = load_control_catalog(CSF), load_control_catalog(SP)
    assert len(csf.current_controls("function")) == 6
    assert len(csf.current_controls("subcategory")) == 106
    assert csf.current("DE.CM-01").parent == "DE.CM"
    assert csf.current("DE.CM").parent == "DE"
    assert {c.id for c in csf.children("GV")} >= {"GV.OC", "GV.SC"}
    assert len(sp.current_controls("family")) == 20
    assert sp.current("AU-9").title == "Protection of Audit Information"
    assert sp.current("AC-2(1)").parent == "AC-2"
    assert sp.current("AC-2").parent == "AC"


def test_withdrawn_ids_are_history_not_current() -> None:
    sp, csf = load_control_catalog(SP), load_control_catalog(CSF)
    with pytest.raises(WithdrawnControlError) as exc:
        sp.current("AC-2(10)")
    assert exc.value.replacement_ids == ("AC-2",)
    assert sp.lookup("SA-12").withdrawn_to == ("SR",)
    with pytest.raises(WithdrawnControlError):
        csf.current("ID.AM-06")
    assert all(not c.withdrawn for c in sp.current_controls())


def test_unknown_id_has_stable_error() -> None:
    with pytest.raises(UnknownControlError) as exc:
        load_control_catalog(SP).current("ZZ-99")
    assert exc.value.code == "controls.unknown_control"


def test_no_statement_or_guidance_text_is_packaged() -> None:
    raw = json.loads(DATA.joinpath("nist-sp800-53-r5.json").read_text())
    assert set(raw["controls"][0]) == {"id", "kind", "title", "parent", "withdrawn", "withdrawn_to"}
    text = DATA.joinpath("nist-sp800-53-r5.json").read_text()
    assert "organization-defined" not in text and '"prose"' not in text


def test_catalog_is_immutable() -> None:
    control = load_control_catalog(SP).current("AC-3")
    with pytest.raises(ValidationError):
        control.title = "changed"  # type: ignore[misc]
