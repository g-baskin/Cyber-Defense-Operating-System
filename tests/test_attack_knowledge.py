"""ATT&CK knowledge subset tests (G0-06, ENG-020, KNOW-001/V12, DET-001 input to V13)."""

import hashlib
import json
from importlib.resources import files

import pytest
from pydantic import ValidationError

from cdos.knowledge import attack
from cdos.knowledge.attack import (
    InactiveTechniqueError,
    UnknownTacticError,
    UnknownTechniqueError,
    load_attack_knowledge,
    verify_packaged_data,
)

DATA = files("cdos.knowledge.attack").joinpath("data")


@pytest.fixture(scope="module")
def kb() -> attack.AttackKnowledge:
    return load_attack_knowledge()


def test_packaged_digest_matches_manifest_and_pin() -> None:
    manifest = verify_packaged_data()
    data = DATA.joinpath(manifest["output"]["file"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == manifest["output"]["sha256"]
    assert manifest["source"]["sha256"] == attack.SOURCE_SHA256
    assert manifest["source"]["commit"] == attack.SOURCE_COMMIT
    assert manifest["source"]["version"] == attack.ATTACK_ENTERPRISE_VERSION == "20.1"


def test_tampered_data_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    real = attack._read_packaged

    def tampered(name: str) -> bytes:
        body = real(name)
        return body + b" " if name.endswith("20.1.json") else body

    monkeypatch.setattr(attack, "_read_packaged", tampered)
    with pytest.raises(attack.AttackIntegrityError) as exc:
        verify_packaged_data()
    assert exc.value.code == "attack.integrity_failure"


def test_attribution_and_pin_are_carried(kb: attack.AttackKnowledge) -> None:
    assert "The MITRE Corporation" in kb.attribution.notice
    assert "reproduce MITRE's copyright" in kb.attribution.license
    assert kb.source.data_requirement_model == "detection-strategy/analytic/data-component"
    assert "Corporation" in DATA.joinpath("NOTICE").read_text()


def test_no_description_prose_is_packaged() -> None:
    raw = DATA.joinpath("enterprise-20.1.json").read_text()
    assert '"description"' not in raw
    assert '"external_references"' not in raw


def test_counts_are_in_sanity_range(kb: attack.AttackKnowledge) -> None:
    current = kb.current_techniques()
    parents = [t for t in current if not t.is_subtechnique]
    subs = [t for t in current if t.is_subtechnique]
    assert 12 <= len(kb.tactics) <= 20
    assert 180 <= len(parents) <= 300
    assert 350 <= len(subs) <= 650
    assert len(kb.data_components) >= 50
    assert len(kb.detection_strategies) >= 300
    assert [t.order for t in kb.tactics] == list(range(1, len(kb.tactics) + 1))


def test_known_technique_and_subtechniques(kb: attack.AttackKnowledge) -> None:
    t1059 = kb.technique("T1059")
    assert t1059.name == "Command and Scripting Interpreter"
    assert "execution" in t1059.tactics
    assert t1059.url == "https://attack.mitre.org/techniques/T1059"
    subs = kb.subtechniques("T1059")
    ids = {s.id for s in subs}
    assert {"T1059.001", "T1059.003", "T1059.004"} <= ids
    assert all(s.parent_id == "T1059" and s.is_subtechnique for s in subs)
    assert kb.technique("T1059.001").name == "PowerShell"


def test_tactic_membership(kb: attack.AttackKnowledge) -> None:
    execution = kb.techniques_by_tactic("TA0002")
    assert kb.tactic("execution").id == "TA0002"
    assert "T1059" in {t.id for t in execution}
    assert all(not t.is_subtechnique for t in execution)
    with_subs = kb.techniques_by_tactic("execution", include_subtechniques=True)
    assert "T1059.001" in {t.id for t in with_subs}
    with pytest.raises(UnknownTacticError):
        kb.tactic("TA9999")


def test_revoked_and_deprecated_are_never_current(kb: attack.AttackKnowledge) -> None:
    inactive = [t for t in kb.techniques if not t.is_current]
    assert inactive, "release is expected to contain revoked/deprecated history"
    current_ids = {t.id for t in kb.current_techniques()}
    revoked = next(t for t in inactive if t.revoked and t.id not in current_ids)
    with pytest.raises(InactiveTechniqueError) as exc:
        kb.technique(revoked.id)
    assert exc.value.code == "attack.inactive_technique"
    assert exc.value.replacement_id == revoked.revoked_by
    for tactic in kb.tactics:
        assert all(
            t.is_current for t in kb.techniques_by_tactic(tactic.id, include_subtechniques=True)
        )


@pytest.mark.parametrize("bad", ["T9999", "T1059.999", "t1059", "", "TA0002"])
def test_unknown_id_raises_stable_error(kb: attack.AttackKnowledge, bad: str) -> None:
    with pytest.raises(UnknownTechniqueError) as exc:
        kb.technique(bad)
    assert exc.value.code == "attack.unknown_technique"
    assert isinstance(exc.value, LookupError)


def test_telemetry_requirements_for_known_technique(kb: attack.AttackKnowledge) -> None:
    reqs = kb.telemetry_requirements("T1059.001")
    assert reqs
    component_ids = {c.id for c in kb.data_components}
    assert all(r.data_component_id in component_ids and r.log_source_name for r in reqs)
    assert all(r.technique_id == "T1059.001" for r in reqs)
    assert kb.data_components_for("T1059.001")
    with pytest.raises(UnknownTechniqueError):
        kb.telemetry_requirements("T0000")


def test_models_are_immutable(kb: attack.AttackKnowledge) -> None:
    with pytest.raises(ValidationError):
        kb.technique("T1059").name = "changed"


def test_manifest_counts_match_loaded_data(kb: attack.AttackKnowledge) -> None:
    manifest = json.loads(DATA.joinpath("enterprise-20.1.manifest.json").read_bytes())
    counts = manifest["counts"]
    assert counts["tactics"] == len(kb.tactics)
    assert counts["detection_strategies"] == len(kb.detection_strategies)
    assert counts["analytics"] == len(kb.analytics)
    assert counts["data_components"] == len(kb.data_components)
    assert counts["techniques_current"] + counts["subtechniques_current"] == len(
        kb.current_techniques()
    )
