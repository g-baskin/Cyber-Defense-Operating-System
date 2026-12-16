"""ENG-038 ATT&CK Navigator layer export and structural validation (layer format 4.5).

Format reference: MITRE ATT&CK Navigator layer file format definition v4.5
(https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md,
repository license Apache-2.0, Navigator release v5.3.2). The spec is a prose document with no
JSON schema; the layer is written and validated independently by CDOS against the documented
properties. No Navigator code, schema or sample layer is copied.

Scores encode telemetry suitability only. Every layer carries the CDOS digest and an explicit
note that it is not a coverage claim.
"""

from __future__ import annotations

import re
from typing import Any, Final

from cdos.detection.coverage import (
    MappingState,
    TechniqueAssurance,
    TelemetryState,
    TenantAttackAssurance,
)

LAYER_FORMAT_VERSION: Final = "4.5"
NAVIGATOR_VERSION: Final = "5.3.2"
SPEC_URL: Final = (
    "https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md"
)
NOTE: Final = (
    "Telemetry suitability from synthetic sampled data only. Not a coverage claim: configuration "
    "and testing are not assessed."
)
_SCORE: Final = {
    TelemetryState.ADEQUATE: 3,
    TelemetryState.PARTIAL: 2,
    TelemetryState.INSUFFICIENT: 1,
}
_COLOR: Final = {
    TelemetryState.ADEQUATE: "#4a7fb0",
    TelemetryState.PARTIAL: "#a9c4dc",
    TelemetryState.INSUFFICIENT: "#e0b25c",
    TelemetryState.UNKNOWN: "#bdbdbd",
    TelemetryState.NOT_APPLICABLE: "#eeeeee",
}
_DOMAINS: Final = frozenset({"enterprise-attack", "mobile-attack", "ics-attack"})
_TOP: Final = frozenset(
    {
        "versions",
        "name",
        "description",
        "domain",
        "customDataURL",
        "filters",
        "sorting",
        "layout",
        "hideDisabled",
        "techniques",
        "gradient",
        "legendItems",
        "showTacticRowBackground",
        "tacticRowBackground",
        "selectTechniquesAcrossTactics",
        "selectSubtechniquesWithParent",
        "selectVisibleTechniques",
        "metadata",
        "links",
    }
)
_TECHNIQUE_KEYS: Final = frozenset(
    {
        "techniqueID",
        "tactic",
        "comment",
        "enabled",
        "score",
        "color",
        "metadata",
        "links",
        "showSubtechniques",
    }
)
_TECHNIQUE_ID: Final = re.compile(r"^T\d{4}(\.\d{3})?$")
_COLOR_RE: Final = re.compile(r"^#[0-9a-fA-F]{6}$")
_SEMVER: Final = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def _metadata(name: str, value: str) -> dict[str, str]:
    return {"name": name, "value": value}


def _technique(item: TechniqueAssurance) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "techniqueID": item.technique_id,
        "comment": (
            f"{item.telemetry.value}; configured: {item.configured.value}; "
            f"tested: {item.tested.value}; assurance: {item.assurance.value}"
        ),
        "color": _COLOR[item.telemetry],
        "enabled": item.telemetry is not TelemetryState.NOT_APPLICABLE,
        "metadata": [
            _metadata("use_cases", ", ".join(item.use_cases)),
            _metadata("assurance_gaps", ", ".join(item.assurance_gaps)),
        ],
    }
    score = _SCORE.get(item.telemetry)
    if score is not None:
        entry["score"] = score
    return entry


def build_layer(view: TenantAttackAssurance) -> dict[str, Any]:
    """Navigator layer 4.5 for one tenant; inactive techniques are listed in metadata only."""
    active = [t for t in view.techniques if t.mapping is MappingState.MAPPED]
    inactive = [t for t in view.techniques if t.mapping is not MappingState.MAPPED]
    metadata: list[dict[str, Any]] = [
        _metadata("note", NOTE),
        _metadata("cdos_evaluator", view.evaluator),
        _metadata("cdos_digest", view.digest),
        _metadata("cdos_applicability_digest", view.applicability_digest),
        _metadata("attack_version", view.attack_version),
        _metadata("tenant_id", str(view.tenant_id)),
    ]
    if inactive:
        metadata.append({"divider": True})
        for item in inactive:
            target = item.replacement_id or "none"
            metadata.append(_metadata(f"inactive {item.technique_id}", f"replacement {target}"))
    return {
        "name": "CDOS telemetry suitability (synthetic)",
        "versions": {
            "attack": view.attack_version.split(".")[0],
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_FORMAT_VERSION,
        },
        "domain": "enterprise-attack",
        "description": NOTE,
        "sorting": 0,
        "hideDisabled": False,
        "techniques": [_technique(t) for t in active],
        "gradient": {"colors": ["#e0b25c", "#4a7fb0"], "minValue": 1, "maxValue": 3},
        "legendItems": [{"label": state.value, "color": color} for state, color in _COLOR.items()],
        "metadata": metadata,
        "links": [{"label": "Layer format 4.5", "url": SPEC_URL}],
    }


class LayerValidationError(ValueError):
    """Names the offending property path only."""


def _fail(path: str) -> LayerValidationError:
    return LayerValidationError(f"invalid layer property: {path}")


def _check_meta_list(value: object, path: str) -> None:
    if not isinstance(value, list):
        raise _fail(path)
    for index, item in enumerate(value):
        here = f"{path}[{index}]"
        if not isinstance(item, dict):
            raise _fail(here)
        if set(item) == {"divider"}:
            if not isinstance(item["divider"], bool):
                raise _fail(here)
        elif set(item) != {"name", "value"} or not all(isinstance(v, str) for v in item.values()):
            raise _fail(here)


def _check_links(value: object, path: str) -> None:
    if not isinstance(value, list):
        raise _fail(path)
    for index, item in enumerate(value):
        here = f"{path}[{index}]"
        if not isinstance(item, dict):
            raise _fail(here)
        if set(item) == {"divider"}:
            continue
        if set(item) != {"label", "url"} or not str(item.get("url", "")).startswith(
            ("https://", "http://")
        ):
            raise _fail(here)


def validate_layer(layer: object) -> None:
    """Structural check against the documented layer 4.5 properties (closed property set)."""
    if not isinstance(layer, dict):
        raise _fail("$")
    if set(layer) - _TOP:
        raise _fail(sorted(set(layer) - _TOP)[0])
    if not isinstance(layer.get("name"), str) or not layer["name"]:
        raise _fail("name")
    if layer.get("domain") not in _DOMAINS:
        raise _fail("domain")
    versions = layer.get("versions")
    if versions is not None:
        if not isinstance(versions, dict) or set(versions) - {"attack", "navigator", "layer"}:
            raise _fail("versions")
        if versions.get("layer") != LAYER_FORMAT_VERSION:
            raise _fail("versions.layer")
        match = _SEMVER.match(str(versions.get("navigator", "")))
        if match is None or tuple(int(p) for p in match.groups()) < (4, 9, 0):
            raise _fail("versions.navigator")
        if "attack" in versions and not isinstance(versions["attack"], str):
            raise _fail("versions.attack")
    for key in ("description", "tacticRowBackground", "customDataURL"):
        if key in layer and not isinstance(layer[key], str):
            raise _fail(key)
    if "sorting" in layer and layer["sorting"] not in (0, 1, 2, 3):
        raise _fail("sorting")
    for key in (
        "hideDisabled",
        "showTacticRowBackground",
        "selectTechniquesAcrossTactics",
        "selectSubtechniquesWithParent",
        "selectVisibleTechniques",
    ):
        if key in layer and not isinstance(layer[key], bool):
            raise _fail(key)
    gradient = layer.get("gradient")
    if gradient is not None:
        if not isinstance(gradient, dict) or set(gradient) != {"colors", "minValue", "maxValue"}:
            raise _fail("gradient")
        colors = gradient["colors"]
        if not isinstance(colors, list) or len(colors) < 2:
            raise _fail("gradient.colors")
        if not all(isinstance(c, str) and _COLOR_RE.match(c) for c in colors):
            raise _fail("gradient.colors")
        low, high = gradient["minValue"], gradient["maxValue"]
        if not all(isinstance(v, int | float) and not isinstance(v, bool) for v in (low, high)):
            raise _fail("gradient")
        if not high > low:
            raise _fail("gradient.maxValue")
    for index, item in enumerate(layer.get("legendItems", [])):
        if not isinstance(item, dict) or set(item) != {"label", "color"}:
            raise _fail(f"legendItems[{index}]")
    if "metadata" in layer:
        _check_meta_list(layer["metadata"], "metadata")
    if "links" in layer:
        _check_links(layer["links"], "links")
    techniques = layer.get("techniques", [])
    if not isinstance(techniques, list):
        raise _fail("techniques")
    for index, item in enumerate(techniques):
        here = f"techniques[{index}]"
        if not isinstance(item, dict) or set(item) - _TECHNIQUE_KEYS:
            raise _fail(here)
        if not isinstance(item.get("techniqueID"), str) or not _TECHNIQUE_ID.match(
            item["techniqueID"]
        ):
            raise _fail(f"{here}.techniqueID")
        if "score" in item and (
            isinstance(item["score"], bool) or not isinstance(item["score"], int | float)
        ):
            raise _fail(f"{here}.score")
        if "color" in item and item["color"] != "" and not _COLOR_RE.match(str(item["color"])):
            raise _fail(f"{here}.color")
        for key in ("enabled", "showSubtechniques"):
            if key in item and not isinstance(item[key], bool):
                raise _fail(f"{here}.{key}")
        for key in ("comment", "tactic"):
            if key in item and not isinstance(item[key], str):
                raise _fail(f"{here}.{key}")
        if "metadata" in item:
            _check_meta_list(item["metadata"], f"{here}.metadata")
        if "links" in item:
            _check_links(item["links"], f"{here}.links")
