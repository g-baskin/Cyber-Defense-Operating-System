"""Bounded validator for the packaged, targeted OCSF 1.10.0 subset (G0-05).

The compiled subset is loaded only from fixed locations shipped with CDOS: the wheel
resource ``cdos/schema/_ocsf/1.10.0`` or, for a source checkout, the repository's
``schemas/ocsf/1.10.0``. There is no network access and no caller-supplied path. Every
file digest is verified against the subset manifest before use.

Validation is structural: classification consistency, required attributes (profile
attributes only when the profile is declared in ``metadata.profiles``), data types,
enums, ``at_least_one``/``just_one`` constraints and nested objects to a bounded depth.
Attributes outside the schema are reported as unmapped, never silently accepted.
Contents of the open ``unmapped``/``xattributes`` containers and ``json_t`` values are
not inspected.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from functools import cache
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

OCSF_VERSION = "1.10.0"
DEFAULT_MAX_DEPTH = 8
MAX_NODES = 10_000
MAX_PATTERN_INPUT = 4_096
CLASSIFICATION = frozenset({"class_uid", "category_uid", "type_uid"})


class IssueCode(StrEnum):
    NOT_AN_OBJECT = "not_an_object"
    UNKNOWN_CLASS = "unknown_class"
    CLASS_MISMATCH = "class_mismatch"
    CATEGORY_MISMATCH = "category_mismatch"
    TYPE_UID_MISMATCH = "type_uid_mismatch"
    MISSING_REQUIRED = "missing_required"
    WRONG_TYPE = "wrong_type"
    INVALID_ENUM = "invalid_enum"
    INVALID_FORMAT = "invalid_format"
    OUT_OF_RANGE = "out_of_range"
    CONSTRAINT_VIOLATION = "constraint_violation"
    MAX_DEPTH_EXCEEDED = "max_depth_exceeded"
    NODE_LIMIT_EXCEEDED = "node_limit_exceeded"


class ValidationIssue(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    code: IssueCode
    path: str
    detail: str


class ValidationResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    ocsf_version: str = OCSF_VERSION
    class_name: str | None
    class_uid: int | None
    errors: tuple[ValidationIssue, ...]
    unmapped: tuple[str, ...]

    @property
    def conforms(self) -> bool:
        """No schema errors. Unmapped attributes are reported separately."""
        return not self.errors

    @property
    def fully_mapped(self) -> bool:
        return self.conforms and not self.unmapped

    @property
    def error_codes(self) -> tuple[IssueCode, ...]:
        return tuple(issue.code for issue in self.errors)


class SchemaIntegrityError(RuntimeError):
    """The packaged subset is missing, altered or malformed."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _join(path: str, name: str) -> str:
    return f"{path}.{name}" if path else name


class _Walk:
    def __init__(self, schema: OcsfSchema, profiles: frozenset[str], max_depth: int) -> None:
        self.schema = schema
        self.profiles = profiles
        self.max_depth = max_depth
        self.nodes = 0
        self.errors: list[ValidationIssue] = []
        self.unmapped: list[str] = []

    def error(self, code: IssueCode, path: str, detail: str) -> None:
        self.errors.append(ValidationIssue(code=code, path=path or "$", detail=detail))

    def walk_object(
        self, value: dict[str, Any], definition: dict[str, Any], path: str, depth: int
    ) -> None:
        if depth > self.max_depth:
            self.error(IssueCode.MAX_DEPTH_EXCEEDED, path, f"nesting exceeds {self.max_depth}")
            return
        attributes: dict[str, Any] = definition["attributes"]
        for name in sorted(value):
            if self.nodes >= MAX_NODES:
                self.error(IssueCode.NODE_LIMIT_EXCEEDED, path, f"more than {MAX_NODES} values")
                return
            self.nodes += 1
            spec = attributes.get(name) if isinstance(name, str) else None
            if spec is None:
                self.unmapped.append(_join(path, str(name)))
            else:
                self.check_value(name, value[name], spec, _join(path, name), depth)
        for name, spec in attributes.items():
            if spec["requirement"] != "required" or value.get(name) is not None:
                continue
            profile = spec.get("profile")
            if profile is None or profile in self.profiles:
                self.error(IssueCode.MISSING_REQUIRED, _join(path, name), "required attribute")
        constraints: dict[str, list[str]] = definition.get("constraints", {})
        for kind, names in sorted(constraints.items()):
            present = sum(1 for name in names if value.get(name) is not None)
            if (kind == "at_least_one" and present < 1) or (kind == "just_one" and present != 1):
                self.error(IssueCode.CONSTRAINT_VIOLATION, path, f"{kind}: {', '.join(names)}")

    def check_value(
        self, name: str, value: object, spec: dict[str, Any], path: str, depth: int
    ) -> None:
        if value is None:
            return
        if spec["is_array"]:
            if not isinstance(value, list):
                self.error(IssueCode.WRONG_TYPE, path, f"expected array of {spec['type']}")
                return
            for index, item in enumerate(value):
                self.nodes += 1
                if self.nodes > MAX_NODES:
                    self.error(IssueCode.NODE_LIMIT_EXCEEDED, path, f"more than {MAX_NODES} values")
                    return
                self.check_single(name, item, spec, f"{path}[{index}]", depth)
        else:
            self.check_single(name, value, spec, path, depth)

    def check_single(
        self, name: str, value: object, spec: dict[str, Any], path: str, depth: int
    ) -> None:
        type_name: str = spec["type"]
        objects = self.schema.objects
        if type_name in objects:
            if not isinstance(value, dict):
                self.error(IssueCode.WRONG_TYPE, path, f"expected object {type_name}")
            elif not objects[type_name].get("open", False):
                self.walk_object(value, objects[type_name], path, depth + 1)
            return
        if not self.check_primitive(value, type_name, path):
            return
        enum: dict[str, str] | None = spec.get("enum")
        if enum is not None and name not in CLASSIFICATION and str(value) not in enum:
            self.error(IssueCode.INVALID_ENUM, path, f"{value!r} is not a defined value")

    def check_primitive(self, value: object, type_name: str, path: str) -> bool:
        definition = self.schema.types[type_name]
        base = definition["base"]
        valid = {
            "string_t": isinstance(value, str),
            "integer_t": _is_int(value),
            "long_t": _is_int(value),
            "float_t": _is_int(value) or isinstance(value, float),
            "boolean_t": isinstance(value, bool),
            "json_t": True,
        }[base]
        if not valid:
            self.error(IssueCode.WRONG_TYPE, path, f"expected {type_name}")
            return False
        if isinstance(value, str):
            limit = definition.get("max_len", MAX_PATTERN_INPUT)
            pattern = self.schema.patterns.get(type_name)
            if len(value) > min(limit, MAX_PATTERN_INPUT) and (pattern or "max_len" in definition):
                self.error(IssueCode.INVALID_FORMAT, path, f"{type_name} value too long")
                return False
            if pattern is not None and pattern.fullmatch(value) is None:
                self.error(IssueCode.INVALID_FORMAT, path, f"not a valid {type_name}")
                return False
        if "range" in definition and isinstance(value, int) and not isinstance(value, bool):
            low, high = definition["range"]
            if not low <= value <= high:
                self.error(IssueCode.OUT_OF_RANGE, path, f"outside {low}..{high}")
                return False
        return True


class OcsfSchema:
    """Immutable view of the packaged, digest-verified OCSF subset."""

    def __init__(self, root: Traversable) -> None:
        manifest = self._read_json(root.joinpath("manifest.json"))
        if manifest.get("version") != OCSF_VERSION:
            raise SchemaIntegrityError("unexpected OCSF subset version")
        for relative, expected in manifest["files"].items():
            target = root
            for part in relative.split("/"):
                target = target.joinpath(part)
            if hashlib.sha256(target.read_bytes()).hexdigest() != expected:
                raise SchemaIntegrityError(f"digest mismatch for {relative}")
        self.manifest: dict[str, Any] = manifest
        self.objects: dict[str, Any] = self._read_json(root.joinpath("objects.json"))
        self.types: dict[str, Any] = self._read_json(root.joinpath("types.json"))
        self.classes: dict[str, dict[str, Any]] = {
            name: self._read_json(root.joinpath("classes", f"{name}.json"))
            for name in manifest["classes"]
        }
        self.class_by_uid = {c["class_uid"]: name for name, c in self.classes.items()}
        try:
            self.patterns = {
                name: re.compile(spec["regex"])
                for name, spec in self.types.items()
                if "regex" in spec
            }
        except re.error as error:
            raise SchemaIntegrityError("invalid type pattern") from error

    @staticmethod
    def _read_json(resource: Traversable) -> dict[str, Any]:
        try:
            data = json.loads(resource.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise SchemaIntegrityError(f"unreadable subset file {resource.name}") from error
        if not isinstance(data, dict):
            raise SchemaIntegrityError(f"unexpected subset file shape {resource.name}")
        return data

    @property
    def class_names(self) -> tuple[str, ...]:
        return tuple(sorted(self.classes))

    def validate(
        self,
        event: object,
        *,
        class_name: str | None = None,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> ValidationResult:
        """Validate an event; ``class_name`` additionally pins the expected class."""
        if not isinstance(event, dict):
            issue = ValidationIssue(code=IssueCode.NOT_AN_OBJECT, path="$", detail="not an object")
            return ValidationResult(class_name=None, class_uid=None, errors=(issue,), unmapped=())
        if class_name is not None and class_name not in self.classes:
            return self._unknown(f"class {class_name!r} is not in the imported subset")
        class_uid = event.get("class_uid")
        if (
            not isinstance(class_uid, int)
            or isinstance(class_uid, bool)
            or class_uid not in self.class_by_uid
        ):
            return self._unknown(f"class_uid {class_uid!r} is not in the imported subset")
        resolved = self.class_by_uid[class_uid]
        definition = self.classes[resolved]
        metadata = event.get("metadata")
        declared = metadata.get("profiles") if isinstance(metadata, dict) else None
        profiles = (
            frozenset(p for p in declared if isinstance(p, str))
            if isinstance(declared, list)
            else frozenset()
        )
        walk = _Walk(self, profiles, max_depth)
        if class_name is not None and class_name != resolved:
            walk.error(IssueCode.CLASS_MISMATCH, "class_uid", f"expected {class_name}")
        category_uid = event.get("category_uid")
        if _is_int(category_uid) and category_uid != definition["category_uid"]:
            walk.error(IssueCode.CATEGORY_MISMATCH, "category_uid", "category does not match class")
        activity_id, type_uid = event.get("activity_id"), event.get("type_uid")
        if (
            isinstance(activity_id, int)
            and isinstance(type_uid, int)
            and not isinstance(activity_id, bool)
            and not isinstance(type_uid, bool)
            and type_uid != class_uid * 100 + activity_id
        ):
            walk.error(
                IssueCode.TYPE_UID_MISMATCH, "type_uid", "must equal class_uid*100+activity_id"
            )
        walk.walk_object(event, definition, "", 0)
        return ValidationResult(
            class_name=resolved,
            class_uid=class_uid,
            errors=tuple(walk.errors),
            unmapped=tuple(walk.unmapped),
        )

    @staticmethod
    def _unknown(detail: str) -> ValidationResult:
        issue = ValidationIssue(code=IssueCode.UNKNOWN_CLASS, path="class_uid", detail=detail)
        return ValidationResult(class_name=None, class_uid=None, errors=(issue,), unmapped=())


def _subset_root() -> Traversable:
    packaged = resources.files("cdos.schema").joinpath("_ocsf", OCSF_VERSION)
    if packaged.is_dir():
        return packaged
    checkout = Path(__file__).resolve().parents[3] / "schemas" / "ocsf" / OCSF_VERSION
    if checkout.is_dir():
        return checkout
    raise SchemaIntegrityError("packaged OCSF subset not found")


@cache
def load_ocsf_schema() -> OcsfSchema:
    return OcsfSchema(_subset_root())


def validate_event(
    event: object, *, class_name: str | None = None, max_depth: int = DEFAULT_MAX_DEPTH
) -> ValidationResult:
    return load_ocsf_schema().validate(event, class_name=class_name, max_depth=max_depth)
