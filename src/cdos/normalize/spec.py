"""Static verification of a declarative mapping against its profile and the pinned OCSF subset.

A mapping is data: native path, OCSF attribute path and one transform from a closed set, plus
declared constants. This module checks that every target exists in the exact packaged OCSF
1.10.0 class, that each transform is compatible with the native data type and the target type,
and that enum tables only use documented native values and defined target values.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from cdos.catalog.models import DataType, MappingVersion, ProfileVersion, Transform
from cdos.schema.ocsf import OCSF_VERSION, load_ocsf_schema

SUPPORTED_CLASSES = frozenset({"api_activity", "authentication", "network_activity"})
RESERVED_TARGETS = frozenset(
    {"class_uid", "category_uid", "type_uid", "metadata.version", "metadata.profiles"}
)
"""Set by the engine from the pinned class, never by a mapping."""

_TEXT_BASES = frozenset({"string_t"})
_INTEGER_BASES = frozenset({"integer_t", "long_t"})

# Closed transform contract: allowed native data types and target type predicate.
_TRANSFORM_NATIVE: dict[Transform, frozenset[DataType]] = {
    Transform.DIRECT: frozenset({DataType.STRING, DataType.INTEGER, DataType.BOOLEAN}),
    Transform.TYPE_CONVERSION: frozenset({DataType.INTEGER, DataType.PORT}),
    Transform.ENUM_TRANSLATION: frozenset({DataType.ENUM}),
    Transform.TIME_NORMALIZATION: frozenset({DataType.TIMESTAMP}),
    Transform.IP_VALIDATION: frozenset({DataType.IP_ADDRESS}),
}


class MappingSpecErrorCode(StrEnum):
    SCHEMA_PIN_MISMATCH = "schema_pin_mismatch"
    PROFILE_PIN_MISMATCH = "profile_pin_mismatch"
    UNKNOWN_TARGET = "unknown_target"
    RESERVED_TARGET = "reserved_target"
    TRANSFORM_INCOMPATIBLE = "transform_incompatible"
    ENUM_TABLE_INVALID = "enum_table_invalid"
    CONSTANT_INVALID = "constant_invalid"
    PROFILE_UNDECLARED = "profile_undeclared"


class MappingSpecError(ValueError):
    """A mapping revision cannot be executed. Messages name paths only, never record values."""

    def __init__(self, code: MappingSpecErrorCode, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code
        self.detail = detail


def resolve_target(class_name: str, path: str) -> dict[str, Any]:
    """Return the attribute spec of a primitive, non-array OCSF attribute path in the class."""
    schema = load_ocsf_schema()
    definition: dict[str, Any] = schema.classes[class_name]
    parts = path.split(".")
    for index, part in enumerate(parts):
        spec: dict[str, Any] | None = definition["attributes"].get(part)
        if spec is None or spec["is_array"]:
            raise MappingSpecError(MappingSpecErrorCode.UNKNOWN_TARGET, path)
        type_name: str = spec["type"]
        if index == len(parts) - 1:
            if type_name not in schema.types:
                raise MappingSpecError(
                    MappingSpecErrorCode.UNKNOWN_TARGET, f"{path}: not primitive"
                )
            return spec
        if type_name not in schema.objects or schema.objects[type_name].get("open", False):
            raise MappingSpecError(MappingSpecErrorCode.UNKNOWN_TARGET, path)
        definition = schema.objects[type_name]
    raise MappingSpecError(MappingSpecErrorCode.UNKNOWN_TARGET, path)  # pragma: no cover


def _base(spec: dict[str, Any]) -> str:
    base: str = load_ocsf_schema().types[spec["type"]]["base"]
    return base


def _target_accepts(spec: dict[str, Any], value: object) -> bool:
    base = _base(spec)
    if isinstance(value, bool):
        ok = base == "boolean_t"
    elif isinstance(value, int):
        ok = base in _INTEGER_BASES
    else:
        ok = base in _TEXT_BASES
    enum: dict[str, str] | None = spec.get("enum")
    return ok and (enum is None or str(value) in enum)


def _check_transform(
    transform: Transform, data_type: DataType, spec: dict[str, Any], label: str
) -> None:
    if data_type not in _TRANSFORM_NATIVE[transform]:
        raise MappingSpecError(MappingSpecErrorCode.TRANSFORM_INCOMPATIBLE, label)
    type_name, base = spec["type"], _base(spec)
    compatible = {
        Transform.DIRECT: (
            (data_type is DataType.STRING and base in _TEXT_BASES and type_name == "string_t")
            or (data_type is DataType.INTEGER and base in _INTEGER_BASES)
            or (data_type is DataType.BOOLEAN and base == "boolean_t")
        ),
        Transform.TYPE_CONVERSION: base in _INTEGER_BASES,
        Transform.ENUM_TRANSLATION: True,
        Transform.TIME_NORMALIZATION: type_name == "timestamp_t",
        Transform.IP_VALIDATION: type_name == "ip_t",
    }[transform]
    if not compatible:
        raise MappingSpecError(MappingSpecErrorCode.TRANSFORM_INCOMPATIBLE, label)


def verify_mapping(mapping: MappingVersion, profile: ProfileVersion) -> None:
    """Raise ``MappingSpecError`` unless the mapping is executable against the exact schema."""
    schema = load_ocsf_schema()
    target = mapping.target_schema
    if (
        target.version != OCSF_VERSION
        or target.artifact_commit != schema.manifest["commit"]
        or target.class_ref not in SUPPORTED_CLASSES
        or target.class_ref not in schema.classes
    ):
        raise MappingSpecError(MappingSpecErrorCode.SCHEMA_PIN_MISMATCH, mapping.mapping_id)
    if (mapping.profile_id, mapping.profile_revision) != (profile.profile_id, profile.revision):
        raise MappingSpecError(MappingSpecErrorCode.PROFILE_PIN_MISMATCH, mapping.mapping_id)
    fields = {field.path: field for field in profile.fields}
    for item in mapping.field_mappings:
        label = f"{item.native_path} -> {item.target_attribute}"
        if item.target_attribute in RESERVED_TARGETS:
            raise MappingSpecError(MappingSpecErrorCode.RESERVED_TARGET, label)
        native = fields.get(item.native_path)
        if native is None:
            raise MappingSpecError(MappingSpecErrorCode.PROFILE_PIN_MISMATCH, label)
        spec = resolve_target(target.class_ref, item.target_attribute)
        _check_transform(item.transform, native.data_type, spec, label)
        for entry in item.enum_map:
            if entry.native not in native.enum_values or not _target_accepts(spec, entry.target):
                raise MappingSpecError(MappingSpecErrorCode.ENUM_TABLE_INVALID, label)
    _check_profiles(mapping)
    for constant in mapping.constants:
        if constant.target_attribute in RESERVED_TARGETS:
            raise MappingSpecError(MappingSpecErrorCode.RESERVED_TARGET, constant.target_attribute)
        spec = resolve_target(target.class_ref, constant.target_attribute)
        if not _target_accepts(spec, constant.value):
            raise MappingSpecError(MappingSpecErrorCode.CONSTANT_INVALID, constant.target_attribute)


def _check_profiles(mapping: MappingVersion) -> None:
    """A mapping that declares OCSF profiles must declare every profile its targets use.

    Profiles must belong to the pinned class. Mappings that declare no profile (all revisions
    before ENG-031) are not checked, so their outputs are unchanged.
    """
    if not mapping.ocsf_profiles:
        return
    definition: dict[str, Any] = load_ocsf_schema().classes[mapping.target_schema.class_ref]
    declared = set(mapping.ocsf_profiles)
    if not declared <= set(definition.get("profiles", ())):
        raise MappingSpecError(MappingSpecErrorCode.PROFILE_UNDECLARED, mapping.mapping_id)
    targets = [m.target_attribute for m in mapping.field_mappings]
    targets += [c.target_attribute for c in mapping.constants]
    for target in targets:
        profile = definition["attributes"][target.split(".", 1)[0]].get("profile")
        if profile is not None and profile not in declared:
            raise MappingSpecError(MappingSpecErrorCode.PROFILE_UNDECLARED, target)
