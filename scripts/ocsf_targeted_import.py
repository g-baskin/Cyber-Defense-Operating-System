"""Compile a minimized, targeted OCSF 1.10.0 subset for CDOS validation (G0-05).

Reads the downloaded upstream tag archive once, verifies its pinned SHA-256, then
extracts those same verified bytes with a restrictive member filter into a fresh
temporary directory it controls and reads only from there. The archive is treated
as untrusted data (JSON parsing only; nothing in it is executed).

Usage (Python 3.13, run with ``-I`` from the repository root):
    uv run python -I scripts/ocsf_targeted_import.py --archive <ocsf-1.10.tar.gz>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tarfile
import tempfile
from collections import deque
from collections.abc import Callable
from io import BytesIO
from pathlib import Path
from typing import Any

PINNED_TAG = "1.10"
PINNED_VERSION = "1.10.0"
PINNED_COMMIT = "2d209039d9c476ab76e83fb58b6f99374d40a994"
PINNED_ARCHIVE_SHA256 = "59d2ca6f6419fb92d0521e9c188350ace7a9819e1d757854bc17352930f4f8db"
ARCHIVE_URL = "https://github.com/ocsf/ocsf-schema/archive/refs/tags/1.10.tar.gz"
TARGET_CLASSES = ("network_activity", "authentication", "api_activity")
PRIMITIVES = ("string_t", "integer_t", "long_t", "float_t", "boolean_t", "json_t")
ARCHIVE_TOP = "ocsf-schema-1.10"
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_EXTRACTED_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 20_000
REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
OUTPUT = REPOSITORY_ROOT / "schemas" / "ocsf" / PINNED_VERSION

Json = dict[str, Any]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load(root: Path, relative: str) -> Json:
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or path.suffix != ".json":
        raise SystemExit(f"refusing path outside source tree: {relative}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SystemExit(f"unexpected JSON shape: {relative}")
    return data


class Compiler:
    def __init__(self, root: Path) -> None:
        self.root = root
        dictionary = load(root, "dictionary.json")
        self.dictionary: Json = dictionary["attributes"]
        self.raw_types: Json = dictionary["types"]["attributes"]
        self.categories: Json = load(root, "categories.json")["attributes"]
        self.events = {
            load(root, str(p.relative_to(root)))["name"]: str(p.relative_to(root))
            for p in sorted((root / "events").rglob("*.json"))
        }
        self.objects = {
            load(root, str(p.relative_to(root)))["name"]: str(p.relative_to(root))
            for p in sorted((root / "objects").glob("*.json"))
        }
        self.used_objects: set[str] = set()
        self.used_types: set[str] = set()

    def own_attributes(self, definition: Json) -> dict[str, Json]:
        """Attributes from $include profiles first (tagged), then the definition's own."""
        merged: dict[str, Json] = {}
        attributes = definition.get("attributes", {})
        for include in attributes.get("$include", []):
            included = load(self.root, include)
            profile = included["name"] if included.get("meta") == "profile" else None
            for name, spec in included.get("attributes", {}).items():
                merged[name] = {**spec, "profile": spec.get("profile", profile)}
        for name, spec in attributes.items():
            if name != "$include":
                merged[name] = merge_attribute(merged.get(name, {}), spec)
        return merged

    def chain(self, name: str, index: dict[str, str], root_names: set[str]) -> list[Json]:
        definitions: list[Json] = []
        current: str | None = name
        while current and current not in root_names:
            definition = load(self.root, index[current])
            definitions.insert(0, definition)
            current = definition.get("extends")
        return definitions

    def resolve(self, definitions: list[Json]) -> dict[str, Json]:
        merged: dict[str, Json] = {}
        for definition in definitions:
            for name, spec in self.own_attributes(definition).items():
                merged[name] = merge_attribute(merged.get(name, {}), spec)
        return {name: self.compile_attribute(name, spec) for name, spec in sorted(merged.items())}

    def compile_attribute(self, name: str, spec: Json) -> Json:
        if name not in self.dictionary:
            raise SystemExit(f"attribute missing from dictionary: {name}")
        base = self.dictionary[name]
        type_name = spec.get("type", base["type"])
        enum = {**base.get("enum", {}), **spec.get("enum", {})}
        out: Json = {
            "type": type_name,
            "is_array": bool(spec.get("is_array", base.get("is_array", False))),
            "requirement": spec.get("requirement", "optional"),
        }
        if enum:
            out["enum"] = {key: enum[key].get("caption", "") for key in sorted(enum, key=enum_key)}
        if spec.get("profile"):
            out["profile"] = spec["profile"]
        if "@deprecated" in spec or "@deprecated" in base:
            out["deprecated"] = True
        if type_name in self.raw_types:
            self.used_types.add(type_name)
        elif type_name in self.objects:
            self.used_objects.add(type_name)
        else:
            raise SystemExit(f"unknown type {type_name} for attribute {name}")
        return out

    def compile_class(self, name: str) -> Json:
        definitions = self.chain(name, self.events, set())
        leaf = definitions[-1]
        category_name = next(d["category"] for d in reversed(definitions) if "category" in d)
        category_uid = int(self.categories[category_name]["uid"])
        constraints: Json = {}
        profiles: list[str] = []
        for definition in definitions:
            constraints.update(definition.get("constraints", {}))
            profiles.extend(p for p in definition.get("profiles", []) if p not in profiles)
        class_uid = category_uid * 1000 + int(leaf["uid"])
        attributes = self.resolve(definitions)
        # Classification enums are class specific (the base event only defines 0).
        attributes["class_uid"]["enum"] = {str(class_uid): leaf["caption"]}
        attributes["category_uid"]["enum"] = {
            str(category_uid): self.categories[category_name]["caption"]
        }
        activities = attributes["activity_id"]["enum"]
        attributes["type_uid"]["enum"] = {
            str(class_uid * 100 + int(key)): f"{leaf['caption']}: {caption}"
            for key, caption in activities.items()
        }
        return {
            "name": name,
            "caption": leaf["caption"],
            "category": category_name,
            "category_uid": category_uid,
            "class_uid": class_uid,
            "extends_chain": [d["name"] for d in definitions],
            "profiles": profiles,
            "constraints": constraints,
            "attributes": attributes,
        }

    def compile_objects(self) -> Json:
        compiled: Json = {}
        queue = deque(sorted(self.used_objects))
        while queue:
            name = queue.popleft()
            if name in compiled:
                continue
            if name == "object":
                # Generic open container (e.g. ``unmapped``): contents are free-form.
                compiled[name] = {
                    "caption": "Object",
                    "open": True,
                    "constraints": {},
                    "attributes": {},
                }
                continue
            definitions = self.chain(name, self.objects, {"object"})
            constraints: Json = {}
            for definition in definitions:
                constraints.update(definition.get("constraints", {}))
            before = set(self.used_objects)
            compiled[name] = {
                "caption": definitions[-1]["caption"],
                "constraints": constraints,
                "attributes": self.resolve(definitions),
            }
            queue.extend(sorted(self.used_objects - before))
        return dict(sorted(compiled.items()))

    def compile_types(self) -> Json:
        compiled: Json = {}
        for name in sorted(set(self.used_types) | set(PRIMITIVES)):
            spec = self.raw_types[name]
            base = name
            while base not in PRIMITIVES:
                base = self.raw_types[base]["type"]
            out: Json = {"base": base}
            for key in ("regex", "max_len", "range", "values"):
                if key in spec:
                    out[key] = spec[key]
            compiled[name] = out
        return compiled


def merge_attribute(parent: Json, child: Json) -> Json:
    merged = {**parent, **child}
    if "enum" in parent or "enum" in child:
        merged["enum"] = {**parent.get("enum", {}), **child.get("enum", {})}
    return merged


def enum_key(key: str) -> tuple[int, str]:
    return (int(key), key) if key.lstrip("-").isdigit() else (1 << 62, key)


def write_json(path: Path, data: Json) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")


class _Budget:
    def __init__(self) -> None:
        self.members = 0
        self.size = 0


def safe_member_filter(budget: _Budget) -> Callable[[tarfile.TarInfo, str], tarfile.TarInfo]:
    """Reject absolute paths, traversal, links/devices and oversized content."""

    def check(member: tarfile.TarInfo, destination: str) -> tarfile.TarInfo:
        name = member.name
        parts = Path(name).parts
        if name.startswith(("/", "\\")) or ".." in parts or not parts:
            raise SystemExit(f"unsafe archive member path: {name!r}")
        if parts[0] != ARCHIVE_TOP:
            raise SystemExit(f"unexpected archive member outside {ARCHIVE_TOP}: {name!r}")
        if member.issym() or member.islnk():
            raise SystemExit(f"archive link members are not allowed: {name!r}")
        if not (member.isfile() or member.isdir()):
            raise SystemExit(f"unsupported archive member type: {name!r}")
        budget.members += 1
        budget.size += member.size
        if budget.members > MAX_MEMBERS or budget.size > MAX_EXTRACTED_BYTES:
            raise SystemExit("archive exceeds extraction limits")
        return tarfile.data_filter(member, destination)

    return check


def extract_verified(data: bytes, destination: Path) -> Path:
    budget = _Budget()
    with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
        # Every member passes safe_member_filter (paths, link types, size caps).
        archive.extractall(destination, filter=safe_member_filter(budget))  # noqa: S202
    root = (destination / ARCHIVE_TOP).resolve()
    if not root.is_dir():
        raise SystemExit(f"archive does not contain {ARCHIVE_TOP}/")
    return root


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.archive.stat().st_size > MAX_ARCHIVE_BYTES:
        raise SystemExit("archive exceeds size limit")
    data = args.archive.read_bytes()  # hash and extract the same bytes
    archive_digest = hashlib.sha256(data).hexdigest()
    if archive_digest != PINNED_ARCHIVE_SHA256:
        raise SystemExit(f"archive digest mismatch: {archive_digest}")
    with tempfile.TemporaryDirectory(prefix="ocsf-import-") as workdir:
        root = extract_verified(data, Path(workdir))
        return build(root, archive_digest)


def build(root: Path, archive_digest: str) -> int:
    version = load(root, "version.json")["version"]
    if version != PINNED_VERSION:
        raise SystemExit(f"unexpected OCSF version: {version}")

    compiler = Compiler(root)
    classes = {name: compiler.compile_class(name) for name in TARGET_CLASSES}
    objects = compiler.compile_objects()
    types = compiler.compile_types()

    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    for name, compiled in classes.items():
        write_json(OUTPUT / "classes" / f"{name}.json", compiled)
    write_json(OUTPUT / "objects.json", objects)
    write_json(OUTPUT / "types.json", types)
    shutil.copyfile(root / "LICENSE", OUTPUT / "LICENSE")
    upstream_notice = (root / "NOTICE").read_text(encoding="utf-8")
    (OUTPUT / "NOTICE").write_text(
        "This directory contains a compiled, minimized subset of the Open Cybersecurity\n"
        f"Schema Framework (OCSF) schema version {PINNED_VERSION} (tag {PINNED_TAG}, commit\n"
        f"{PINNED_COMMIT}), from https://github.com/ocsf/ocsf-schema,\n"
        "licensed under the Apache License, Version 2.0 (see LICENSE in this directory).\n"
        "Modifications: selected event classes, objects and data types were resolved\n"
        "(extends chains, profile includes, dictionary types and enums) and descriptive\n"
        "text was removed by scripts/ocsf_targeted_import.py. OCSF is an open standard;\n"
        "CDOS claims no ownership of it.\n\nUpstream NOTICE follows.\n\n" + upstream_notice,
        encoding="utf-8",
    )
    files = sorted(p for p in OUTPUT.rglob("*") if p.is_file())
    manifest = {
        "name": "Open Cybersecurity Schema Framework (targeted subset)",
        "repository": "https://github.com/ocsf/ocsf-schema",
        "tag": PINNED_TAG,
        "version": PINNED_VERSION,
        "commit": PINNED_COMMIT,
        "archive_url": ARCHIVE_URL,
        "archive_sha256": archive_digest,
        "license": "Apache-2.0",
        "redistribution": (
            "Compiled verbatim subset of Apache-2.0 OCSF specification data, redistributed "
            "for interoperability with LICENSE and attribution NOTICE"
        ),
        "generator": "scripts/ocsf_targeted_import.py",
        "classes": {name: c["class_uid"] for name, c in classes.items()},
        "object_count": len(objects),
        "type_count": len(types),
        "ai_activity_class": None,
        "ai_note": "OCSF 1.10.0 defines no AI/agent activity class; the ai_operation profile is "
        "included through the network, iam and application category attributes.",
        "files": {str(p.relative_to(OUTPUT)): sha256_file(p) for p in files},
    }
    write_json(OUTPUT / "manifest.json", manifest)
    print(f"classes={len(classes)} objects={len(objects)} types={len(types)} files={len(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
