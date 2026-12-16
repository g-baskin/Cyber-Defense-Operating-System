"""Pinned, minimized NIST control catalogs (ENG-039, GRC-001, AI-002, KNOW-001).

Data is loaded only from packaged files and verified against digests pinned in this module, not
only against the packaged manifest. Catalogs hold identifiers, titles, hierarchy and withdrawn
status; they carry no implementation, assessment or compliance meaning. Withdrawn identifiers are
kept for history and are never returned as current.
"""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from functools import cache
from importlib.resources import files
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr


class ControlFramework(StrEnum):
    """Catalog identifiers; each value names one exact pinned release."""

    NIST_CSF_2_0 = "nist-csf-2.0"
    NIST_SP800_53_R5 = "nist-sp800-53-r5"


SOURCE_COMMIT: Final = "f0de6d8d8c059d374f15e0ae07508d82e370fc1d"
CATALOG_VERSIONS: Final[dict[ControlFramework, str]] = {
    ControlFramework.NIST_CSF_2_0: "2.0",
    ControlFramework.NIST_SP800_53_R5: "5.2.0",
}
SOURCE_SHA256: Final[dict[ControlFramework, str]] = {
    ControlFramework.NIST_CSF_2_0: (
        "0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2"
    ),
    ControlFramework.NIST_SP800_53_R5: (
        "64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb"
    ),
}
OUTPUT_SHA256: Final[dict[ControlFramework, str]] = {
    ControlFramework.NIST_CSF_2_0: (
        "e87f7ced325bac9f3a9fe7cdc298bfdd02f9d9038e401993ce52da90e8f5f92c"
    ),
    ControlFramework.NIST_SP800_53_R5: (
        "d139e3c33d4b72316897c6acfa5856a1bd5adc763e8db1b012c973f053501f0c"
    ),
}
_MANIFEST_FILE: Final = "manifest.json"
_SHA256 = r"^[0-9a-f]{64}$"


class ControlKnowledgeError(Exception):
    """Base error with a stable machine-readable code."""

    code = "controls.knowledge_error"


class ControlIntegrityError(ControlKnowledgeError):
    code = "controls.integrity_failure"


class UnknownControlError(ControlKnowledgeError, LookupError):
    code = "controls.unknown_control"

    def __init__(self, framework: ControlFramework, control_id: str) -> None:
        super().__init__(f"{self.code}: {framework.value} {control_id!r}")
        self.framework = framework
        self.control_id = control_id


class WithdrawnControlError(ControlKnowledgeError, LookupError):
    """The identifier exists in the release but is withdrawn."""

    code = "controls.withdrawn_control"

    def __init__(self, framework: ControlFramework, control: Control) -> None:
        super().__init__(f"{self.code}: {framework.value} {control.id!r}")
        self.control = control
        self.replacement_ids = control.withdrawn_to


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class CatalogSource(_Frozen):
    framework: str
    version: str
    title: str
    repository: str
    tag: str
    commit: str
    path: str
    url: str
    sha256: str = Field(pattern=_SHA256)
    size_bytes: int = Field(gt=0)
    oscal_version: str
    catalog_last_modified: str
    release_date: str
    reference_urls: tuple[str, ...]
    retrieved: str


class CatalogRights(_Frozen):
    status: Literal["public_domain_us_cc0_worldwide"]
    statement: str
    license_url: str


ControlKind = Literal["function", "category", "subcategory", "family", "control", "enhancement"]


class Control(_Frozen):
    id: str = Field(min_length=2, max_length=16)
    kind: ControlKind
    title: str = Field(min_length=1, max_length=400)
    parent: str | None
    withdrawn: bool
    withdrawn_to: tuple[str, ...] = ()


class ControlCatalog(_Frozen):
    schema_: Literal["cdos.control-catalog/1"] = Field(alias="schema")
    catalog_id: ControlFramework
    source: CatalogSource
    rights: CatalogRights
    controls: tuple[Control, ...]

    _by_id: dict[str, Control] = PrivateAttr(default_factory=dict)

    def model_post_init(self, context: Any, /) -> None:
        self._by_id = {c.id: c for c in self.controls}
        if len(self._by_id) != len(self.controls):
            raise ValueError("duplicate control identifiers")
        for c in self.controls:
            if c.parent is not None and c.parent not in self._by_id:
                raise ValueError(f"dangling parent for {c.id}")

    @property
    def framework(self) -> ControlFramework:
        return self.catalog_id

    @property
    def version(self) -> str:
        return self.source.version

    def lookup(self, control_id: str) -> Control:
        """Return any identifier in the release, including withdrawn ones."""
        try:
            return self._by_id[control_id]
        except KeyError:
            raise UnknownControlError(self.catalog_id, control_id) from None

    def current(self, control_id: str) -> Control:
        """Return a current (not withdrawn) identifier or raise a stable error."""
        control = self.lookup(control_id)
        if control.withdrawn:
            raise WithdrawnControlError(self.catalog_id, control)
        return control

    def children(self, control_id: str) -> tuple[Control, ...]:
        self.lookup(control_id)
        return tuple(c for c in self.controls if c.parent == control_id)

    def current_controls(self, kind: ControlKind | None = None) -> tuple[Control, ...]:
        return tuple(
            c for c in self.controls if not c.withdrawn and (kind is None or c.kind == kind)
        )


def _read_packaged(name: str) -> bytes:
    return files("cdos.knowledge.controls").joinpath("data", name).read_bytes()


def verify_packaged_data() -> dict[str, Any]:
    """Check every packaged catalog against the in-code pins and the manifest; fail closed."""
    try:
        manifest = json.loads(_read_packaged(_MANIFEST_FILE))
        entries = manifest["catalogs"]
        for framework in ControlFramework:
            entry = entries[framework.value]
            body = _read_packaged(f"{framework.value}.json")
            digest = hashlib.sha256(body).hexdigest()
            if digest != OUTPUT_SHA256[framework] or digest != entry["sha256"]:
                raise ControlIntegrityError(f"{framework.value}: output digest mismatch")
            if entry["source_sha256"] != SOURCE_SHA256[framework]:
                raise ControlIntegrityError(f"{framework.value}: source pin mismatch")
    except ControlIntegrityError:
        raise
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise ControlIntegrityError(f"manifest unreadable: {type(exc).__name__}") from None
    return dict(manifest)


@cache
def load_control_catalog(framework: ControlFramework | str) -> ControlCatalog:
    """Load one verified catalog; cached because it is immutable."""
    fw = ControlFramework(framework)
    verify_packaged_data()
    catalog = ControlCatalog.model_validate_json(_read_packaged(f"{fw.value}.json"))
    if (
        catalog.catalog_id is not fw
        or catalog.source.sha256 != SOURCE_SHA256[fw]
        or catalog.source.commit != SOURCE_COMMIT
        or catalog.version != CATALOG_VERSIONS[fw]
    ):
        raise ControlIntegrityError(f"{fw.value}: source metadata mismatch")
    return catalog


__all__ = [
    "CATALOG_VERSIONS",
    "CatalogRights",
    "CatalogSource",
    "Control",
    "ControlCatalog",
    "ControlFramework",
    "ControlIntegrityError",
    "ControlKnowledgeError",
    "UnknownControlError",
    "WithdrawnControlError",
    "load_control_catalog",
    "verify_packaged_data",
]
