"""Pinned, minimized MITRE ATT&CK Enterprise knowledge (G0-06, ENG-020, KNOW-001).

Data is loaded only from the packaged file and verified against its packaged manifest digest.
Revoked or deprecated techniques are never returned as current. Telemetry requirements describe
what ATT&CK says could detect a technique; they are not evidence that CDOS or any source detects
it (DET-001, ENG-022 separate mapped/configured/tested states).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from functools import lru_cache
from importlib.resources import files
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

ATTACK_ENTERPRISE_VERSION: Final = "20.1"
SOURCE_SHA256: Final = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
SOURCE_COMMIT: Final = "f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7"
_DATA_FILE: Final = f"enterprise-{ATTACK_ENTERPRISE_VERSION}.json"
_MANIFEST_FILE: Final = f"enterprise-{ATTACK_ENTERPRISE_VERSION}.manifest.json"


class AttackKnowledgeError(Exception):
    """Base error with a stable machine-readable code."""

    code = "attack.knowledge_error"


class AttackIntegrityError(AttackKnowledgeError):
    code = "attack.integrity_failure"


class UnknownTechniqueError(AttackKnowledgeError, LookupError):
    code = "attack.unknown_technique"

    def __init__(self, technique_id: str) -> None:
        super().__init__(f"{self.code}: {technique_id!r}")
        self.technique_id = technique_id


class InactiveTechniqueError(AttackKnowledgeError, LookupError):
    """The ID exists in the release but is revoked or deprecated."""

    code = "attack.inactive_technique"

    def __init__(self, technique: Technique) -> None:
        super().__init__(f"{self.code}: {technique.id!r}")
        self.technique = technique
        self.replacement_id = technique.revoked_by


class UnknownTacticError(AttackKnowledgeError, LookupError):
    code = "attack.unknown_tactic"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Attribution(_Frozen):
    notice: str
    license: str
    disclaimer: str
    trademark: str
    modification: str
    terms_url: str


class SourcePin(_Frozen):
    domain: str
    version: str
    repository: str
    tag: str
    commit: str
    path: str
    url: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int
    stix_spec_version: str
    terms_url: str
    attack_spec_version: str
    collection_modified: str
    retrieved: str
    data_requirement_model: str


class Tactic(_Frozen):
    id: str = Field(pattern=r"^TA\d{4}$")
    name: str
    shortname: str
    order: int = Field(ge=1)
    url: str


class Technique(_Frozen):
    id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    name: str
    tactics: tuple[str, ...]
    platforms: tuple[str, ...]
    is_subtechnique: bool
    parent_id: str | None
    revoked: bool
    deprecated: bool
    revoked_by: str | None
    url: str

    @property
    def is_current(self) -> bool:
        return not self.revoked and not self.deprecated


class LogSource(_Frozen):
    name: str
    channel: str


class LogSourceReference(_Frozen):
    data_component_id: str
    name: str
    channel: str


class DataComponent(_Frozen):
    id: str = Field(pattern=r"^DC\d{4}$")
    name: str
    revoked: bool
    deprecated: bool
    log_sources: tuple[LogSource, ...]
    url: str


class Analytic(_Frozen):
    id: str = Field(pattern=r"^AN\d{4}$")
    platforms: tuple[str, ...]
    revoked: bool
    deprecated: bool
    log_source_references: tuple[LogSourceReference, ...]
    url: str


class DetectionStrategy(_Frozen):
    id: str = Field(pattern=r"^DET\d{4}$")
    name: str
    revoked: bool
    deprecated: bool
    analytic_ids: tuple[str, ...]
    technique_ids: tuple[str, ...]
    url: str


class TelemetryRequirement(_Frozen):
    """One ATT&CK-documented log source that an analytic uses for a technique."""

    technique_id: str
    detection_strategy_id: str
    analytic_id: str
    platforms: tuple[str, ...]
    data_component_id: str
    data_component_name: str
    log_source_name: str
    log_source_channel: str


class AttackKnowledge(_Frozen):
    schema_: str = Field(alias="schema", pattern=r"^cdos\.attack-subset/1$")
    source: SourcePin
    attribution: Attribution
    tactics: tuple[Tactic, ...]
    techniques: tuple[Technique, ...]
    detection_strategies: tuple[DetectionStrategy, ...]
    analytics: tuple[Analytic, ...]
    data_components: tuple[DataComponent, ...]
    _current_index: dict[str, Technique] = PrivateAttr(default_factory=dict)

    def model_post_init(self, context: Any, /) -> None:
        self._current_index.update({t.id: t for t in self.techniques if t.is_current})

    def _current(self) -> Mapping[str, Technique]:
        return self._current_index

    def technique(self, technique_id: str) -> Technique:
        """Return a current technique; raise for unknown, revoked or deprecated IDs."""
        found = self._current().get(technique_id)
        if found is not None:
            return found
        for candidate in self.techniques:
            if candidate.id == technique_id:
                raise InactiveTechniqueError(candidate)
        raise UnknownTechniqueError(technique_id)

    def current_techniques(self) -> tuple[Technique, ...]:
        return tuple(self._current().values())

    def tactic(self, tactic_id_or_shortname: str) -> Tactic:
        for tactic in self.tactics:
            if tactic_id_or_shortname in (tactic.id, tactic.shortname):
                return tactic
        raise UnknownTacticError(f"{UnknownTacticError.code}: {tactic_id_or_shortname!r}")

    def techniques_by_tactic(
        self, tactic_id_or_shortname: str, *, include_subtechniques: bool = False
    ) -> tuple[Technique, ...]:
        shortname = self.tactic(tactic_id_or_shortname).shortname
        return tuple(
            t
            for t in self._current().values()
            if shortname in t.tactics and (include_subtechniques or not t.is_subtechnique)
        )

    def subtechniques(self, technique_id: str) -> tuple[Technique, ...]:
        parent = self.technique(technique_id)
        return tuple(t for t in self._current().values() if t.parent_id == parent.id)

    def telemetry_requirements(self, technique_id: str) -> tuple[TelemetryRequirement, ...]:
        """ATT&CK data components/log sources documented for current detection strategies."""
        technique = self.technique(technique_id)
        analytics = {a.id: a for a in self.analytics if not a.revoked and not a.deprecated}
        components = {c.id: c for c in self.data_components}
        result: list[TelemetryRequirement] = []
        for strategy in self.detection_strategies:
            if strategy.revoked or strategy.deprecated:
                continue
            if technique.id not in strategy.technique_ids:
                continue
            for analytic_id in strategy.analytic_ids:
                analytic = analytics.get(analytic_id)
                if analytic is None:
                    continue
                for ref in analytic.log_source_references:
                    component = components[ref.data_component_id]
                    result.append(
                        TelemetryRequirement(
                            technique_id=technique.id,
                            detection_strategy_id=strategy.id,
                            analytic_id=analytic.id,
                            platforms=analytic.platforms,
                            data_component_id=component.id,
                            data_component_name=component.name,
                            log_source_name=ref.name,
                            log_source_channel=ref.channel,
                        )
                    )
        return tuple(result)

    def data_components_for(self, technique_id: str) -> tuple[DataComponent, ...]:
        wanted = {r.data_component_id for r in self.telemetry_requirements(technique_id)}
        return tuple(c for c in self.data_components if c.id in wanted)


def _read_packaged(name: str) -> bytes:
    return files(__package__).joinpath("data", name).read_bytes()


def verify_packaged_data() -> dict[str, Any]:
    """Check the packaged data against its manifest and the pinned source; return the manifest."""
    manifest: dict[str, Any] = json.loads(_read_packaged(_MANIFEST_FILE))
    data = _read_packaged(_DATA_FILE)
    if manifest.get("output", {}).get("file") != _DATA_FILE:
        raise AttackIntegrityError(f"{AttackIntegrityError.code}: manifest file mismatch")
    if hashlib.sha256(data).hexdigest() != manifest["output"]["sha256"]:
        raise AttackIntegrityError(f"{AttackIntegrityError.code}: data digest mismatch")
    source = manifest.get("source", {})
    if source.get("sha256") != SOURCE_SHA256 or source.get("commit") != SOURCE_COMMIT:
        raise AttackIntegrityError(f"{AttackIntegrityError.code}: source pin mismatch")
    return manifest


@lru_cache(maxsize=1)
def load_attack_knowledge() -> AttackKnowledge:
    """Load the digest-verified packaged ATT&CK subset. No path or network input is accepted."""
    verify_packaged_data()
    knowledge = AttackKnowledge.model_validate_json(_read_packaged(_DATA_FILE))
    if (
        knowledge.source.sha256 != SOURCE_SHA256
        or knowledge.source.version != ATTACK_ENTERPRISE_VERSION
    ):
        raise AttackIntegrityError(f"{AttackIntegrityError.code}: embedded source pin mismatch")
    return knowledge


__all__ = [
    "ATTACK_ENTERPRISE_VERSION",
    "Analytic",
    "AttackIntegrityError",
    "AttackKnowledge",
    "AttackKnowledgeError",
    "Attribution",
    "DataComponent",
    "DetectionStrategy",
    "InactiveTechniqueError",
    "LogSource",
    "LogSourceReference",
    "SourcePin",
    "Tactic",
    "TelemetryRequirement",
    "Technique",
    "UnknownTacticError",
    "UnknownTechniqueError",
    "load_attack_knowledge",
    "verify_packaged_data",
]
