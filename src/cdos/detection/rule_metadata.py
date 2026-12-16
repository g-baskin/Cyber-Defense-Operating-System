"""ENG-038 portable detection rule metadata for ENG-020 use cases (metadata only, never run).

Each record describes a use case as rule *metadata*: identifier, title, status, ATT&CK tags in
the ``attack.tNNNN`` form and the data it requires. It carries no detection logic, query or
condition, and nothing here executes, compiles or deploys a rule.

``sigma`` is a subset of the metadata attributes documented in the Sigma rules specification
v2.1.0 (https://github.com/SigmaHQ/sigma-specification; the specification is public domain):
``title``, ``id``, ``status``, ``description`` and ``tags``. It is not a complete Sigma rule
because it has no ``logsource`` or ``detection``; its ``status`` is therefore ``unsupported``
("cannot be used in its current state"). No content from any rule repository is used.
"""

from __future__ import annotations

from typing import Final
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, ConfigDict

from cdos.detection.usecases import DetectionUseCase, Necessity, UseCaseLibrary
from cdos.knowledge.attack import AttackKnowledge, InactiveTechniqueError, UnknownTechniqueError

SIGMA_SPEC_VERSION: Final = "2.1.0"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RequiredData(_Frozen):
    event_family: str
    ocsf_class: str
    required_roles: tuple[str, ...]
    helpful_roles: tuple[str, ...]


class SigmaMetadata(_Frozen):
    title: str
    id: str
    status: str = "unsupported"
    description: str
    tags: tuple[str, ...]


class RuleMetadata(_Frozen):
    use_case_id: str
    revision: int
    content_digest: str
    title: str
    review_status: str
    attack_tags: tuple[str, ...]
    inactive_techniques: tuple[str, ...]
    required_data: tuple[RequiredData, ...]
    executable: bool = False
    sigma_spec_version: str = SIGMA_SPEC_VERSION
    sigma: SigmaMetadata


def attack_tags(
    use_case: DetectionUseCase, attack: AttackKnowledge
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Technique and tactic tags for current techniques, plus the inactive technique IDs."""
    tags: set[str] = set()
    inactive: list[str] = []
    for technique_id in use_case.techniques:
        try:
            technique = attack.technique(technique_id)
        except (InactiveTechniqueError, UnknownTechniqueError):
            inactive.append(technique_id)
            continue
        tags.add(f"attack.{technique.id.lower()}")
        tags.update(f"attack.{tactic}" for tactic in technique.tactics)
    return tuple(sorted(tags)), tuple(sorted(inactive))


def rule_metadata(use_case: DetectionUseCase, attack: AttackKnowledge) -> RuleMetadata:
    tags, inactive = attack_tags(use_case, attack)
    rule_id = str(uuid5(NAMESPACE_URL, f"cdos:usecase:{use_case.use_case_id}:r{use_case.revision}"))
    return RuleMetadata(
        use_case_id=use_case.use_case_id,
        revision=use_case.revision,
        content_digest=use_case.content_digest,
        title=use_case.title,
        review_status=use_case.review.status.value,
        attack_tags=tags,
        inactive_techniques=inactive,
        required_data=tuple(
            RequiredData(
                event_family=family.event_family.value,
                ocsf_class=family.ocsf_class,
                required_roles=tuple(
                    f.role.value for f in family.fields if f.necessity is Necessity.REQUIRED
                ),
                helpful_roles=tuple(
                    f.role.value for f in family.fields if f.necessity is Necessity.HELPFUL
                ),
            )
            for family in use_case.data
        ),
        sigma=SigmaMetadata(
            title=use_case.title, id=rule_id, description=use_case.objective, tags=tags
        ),
    )


def library_rule_metadata(
    library: UseCaseLibrary, attack: AttackKnowledge
) -> tuple[RuleMetadata, ...]:
    return tuple(rule_metadata(u, attack) for u in library.use_cases)
