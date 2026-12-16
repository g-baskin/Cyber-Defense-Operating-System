"""Build a deterministic CycloneDX 1.6 JSON SBOM from the repository lock files.

Traceability: ENG-026, REG-08/REG-10, S08a, S10a.

Inputs: ``uv.lock`` (Python) and ``web/package-lock.json`` (frontend). Each locked package becomes
a component with its version, purl and the hashes recorded in the lock. Licenses come only from
the lock: npm records them; ``uv.lock`` does not, so Python licenses come from the committed
register ``docs/assurance/python-license-register.json`` (built from installed distribution
metadata by ``scripts/build_python_license_register.py``) when its entry matches the locked name
and version. A package without a declared license keeps
``cdos:license = unknown (not recorded in uv.lock)``. Nothing is guessed or fetched.

Output is deterministic: sorted components, no timestamp and a serial number derived from the
content. ``--check`` exits 1 when the committed SBOM differs from a fresh build.

Usage:
    python scripts/build_sbom.py [--root .] [--out docs/assurance/sbom.cdx.json] [--check]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import tomllib
import uuid
from pathlib import Path
from typing import Any

SPEC_VERSION = "1.6"
TOOL_NAME = "cdos-build-sbom"
TOOL_VERSION = "1.1.0"
DEFAULT_OUT = Path("docs/assurance/sbom.cdx.json")
SPDX_SCHEMA = Path("schemas/cyclonedx/1.6/spdx.schema.json")
PY_LICENSE_REGISTER = Path("docs/assurance/python-license-register.json")
PY_LICENSE_UNKNOWN = "unknown (not recorded in uv.lock)"
NPM_LICENSE_UNKNOWN = "unknown (not recorded in package-lock.json)"
SRI_ALGORITHMS = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
HEX_LENGTHS = {"SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128}
PURL = re.compile(r"^pkg:(pypi|npm)/[A-Za-z0-9%._~/-]+@[A-Za-z0-9._+!-]+$")

Json = dict[str, Any]


class SbomError(ValueError):
    """Raised when a lock file or the generated SBOM is not structurally valid."""


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _prop(name: str, value: str) -> Json:
    return {"name": name, "value": value}


def _spdx_ids(root: Path) -> frozenset[str]:
    schema = json.loads((root / SPDX_SCHEMA).read_text(encoding="utf-8"))
    return frozenset(schema["enum"])


def _license_entry(value: str, spdx: frozenset[str]) -> Json:
    if value in spdx:
        return {"license": {"id": value}}
    if re.search(r"\s(OR|AND|WITH)\s|[()]", value):
        return {"expression": value}
    return {"license": {"name": value}}


def _sha256_from_uv(raw: str) -> Json:
    algorithm, _, digest = raw.partition(":")
    if algorithm != "sha256" or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise SbomError(f"unsupported uv.lock hash: {raw[:20]}")
    return {"alg": "SHA-256", "content": digest}


def _hashes_from_sri(integrity: str) -> list[Json]:
    hashes = []
    for token in integrity.split():
        algorithm, _, encoded = token.partition("-")
        if algorithm not in SRI_ALGORITHMS:
            raise SbomError(f"unsupported integrity algorithm: {algorithm}")
        digest = base64.b64decode(encoded, validate=True).hex()
        hashes.append({"alg": SRI_ALGORITHMS[algorithm], "content": digest})
    return sorted(hashes, key=lambda item: (item["alg"], item["content"]))


def _python_runtime_names(packages: dict[str, Json], root_name: str) -> set[str]:
    """Names reachable from the project's runtime dependencies (extras included)."""
    seen: set[str] = set()
    pending: list[tuple[str, tuple[str, ...]]] = [
        (dep["name"], tuple(dep.get("extra", ()))) for dep in packages[root_name]["dependencies"]
    ]
    while pending:
        name, extras = pending.pop()
        package = packages.get(name)
        if package is None:
            raise SbomError(f"uv.lock dependency {name!r} has no package entry")
        deps = list(package.get("dependencies", []))
        for extra in extras:
            deps.extend(package.get("optional-dependencies", {}).get(extra, []))
        if name in seen and not extras:
            continue
        seen.add(name)
        pending.extend((dep["name"], tuple(dep.get("extra", ()))) for dep in deps)
    return seen


def python_license_register(path: Path) -> dict[str, Json]:
    """Register entries keyed by locked name; absent register means every license is unknown."""
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {entry["name"]: entry for entry in data["packages"]}


def python_components(
    lock_path: Path,
    spdx: frozenset[str] = frozenset(),
    register: dict[str, Json] | None = None,
) -> tuple[Json, list[Json]]:
    register = register or {}
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    packages = {package["name"]: package for package in lock["package"]}
    roots = [p for p in lock["package"] if "editable" in p.get("source", {})]
    if len(roots) != 1:
        raise SbomError("uv.lock must contain exactly one editable project package")
    root = roots[0]
    runtime = _python_runtime_names(packages, root["name"])
    components = []
    for package in lock["package"]:
        if package is root:
            continue
        name, version = package["name"], package["version"]
        if "registry" not in package.get("source", {}):
            raise SbomError(f"uv.lock package {name!r} is not from a registry")
        references = []
        artifacts = ([package["sdist"]] if "sdist" in package else []) + package.get("wheels", [])
        for artifact in artifacts:
            references.append(
                {
                    "type": "distribution",
                    "url": artifact["url"],
                    "hashes": [_sha256_from_uv(artifact["hash"])],
                }
            )
        if not references:
            raise SbomError(f"uv.lock package {name!r} has no hashed artifact")
        normalized = _normalize_pypi(name)
        entry = register.get(name)
        if entry is not None and entry["version"] != version:
            raise SbomError(f"license register is stale for {name!r}; rebuild it")
        declared = entry["licenses"] if entry is not None else []
        license_props = (
            [_prop("cdos:license-source", f"distribution metadata ({entry['source']})")]
            if declared and entry is not None
            else [_prop("cdos:license", PY_LICENSE_UNKNOWN)]
        )
        component: Json = {
            "type": "library",
            "bom-ref": f"pypi:{normalized}@{version}",
            "name": normalized,
            "version": version,
            "purl": f"pkg:pypi/{normalized}@{version}",
            "scope": "required" if name in runtime else "excluded",
            "externalReferences": sorted(references, key=lambda ref: ref["url"]),
            "properties": [
                _prop("cdos:ecosystem", "pypi"),
                *license_props,
                _prop("cdos:lockfile", "uv.lock"),
            ],
        }
        if declared:
            component["licenses"] = [_license_entry(value, spdx) for value in declared]
        components.append(component)
    return root, components


def _npm_name(path: str) -> str:
    return path.rsplit("node_modules/", 1)[-1]


def _npm_purl(name: str, version: str) -> str:
    if name.startswith("@"):
        scope, _, bare = name[1:].partition("/")
        return f"pkg:npm/%40{scope}/{bare}@{version}"
    return f"pkg:npm/{name}@{version}"


def npm_components(lock_path: Path, spdx: frozenset[str]) -> list[Json]:
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    if lock.get("lockfileVersion") != 3:
        raise SbomError("web/package-lock.json must be lockfileVersion 3")
    merged: dict[str, Json] = {}
    for path, entry in sorted(lock["packages"].items()):
        if path == "" or entry.get("link"):
            continue
        name, version = _npm_name(path), entry["version"]
        integrity, resolved = entry.get("integrity"), entry.get("resolved")
        if not integrity or not resolved:
            raise SbomError(f"npm package {path!r} has no integrity or resolved URL")
        ref = f"npm:{name}@{version}"
        hashes = _hashes_from_sri(integrity)
        if entry.get("dev"):
            scope = "excluded"
        elif entry.get("optional"):
            scope = "optional"
        else:
            scope = "required"
        current = merged.get(ref)
        if current is not None:
            if current["hashes"] != hashes:
                raise SbomError(f"npm package {ref} has conflicting integrity values")
            rank = {"required": 0, "optional": 1, "excluded": 2}
            if rank[scope] < rank[current["scope"]]:
                current["scope"] = scope
            current["properties"].append(_prop("cdos:npm-path", path))
            continue
        component: Json = {
            "type": "library",
            "bom-ref": ref,
            "name": name,
            "version": version,
            "purl": _npm_purl(name, version),
            "scope": scope,
            "hashes": hashes,
            "externalReferences": [{"type": "distribution", "url": resolved, "hashes": hashes}],
            "properties": [
                _prop("cdos:ecosystem", "npm"),
                _prop("cdos:lockfile", "web/package-lock.json"),
                _prop("cdos:npm-path", path),
            ],
        }
        license_value = entry.get("license")
        if isinstance(license_value, str) and license_value.strip():
            component["licenses"] = [_license_entry(license_value.strip(), spdx)]
        else:
            component["properties"].append(_prop("cdos:license", NPM_LICENSE_UNKNOWN))
        merged[ref] = component
    for component in merged.values():
        component["properties"].sort(key=lambda item: (item["name"], item["value"]))
    return list(merged.values())


def build_sbom(root: Path) -> Json:
    spdx = _spdx_ids(root)
    uv_lock, npm_lock = root / "uv.lock", root / "web" / "package-lock.json"
    register = python_license_register(root / PY_LICENSE_REGISTER)
    project, py_components = python_components(uv_lock, spdx, register)
    components = py_components + npm_components(npm_lock, spdx)
    components.sort(key=lambda item: item["bom-ref"])
    name = _normalize_pypi(project["name"])
    metadata: Json = {
        "component": {
            "type": "application",
            "bom-ref": f"pypi:{name}@{project['version']}",
            "name": name,
            "version": project["version"],
            "purl": f"pkg:pypi/{name}@{project['version']}",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        "tools": {
            "components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]
        },
        "properties": [
            _prop("cdos:input:uv.lock:sha256", _sha256_file(uv_lock)),
            _prop("cdos:input:web/package-lock.json:sha256", _sha256_file(npm_lock)),
            _prop(
                "cdos:license-policy",
                "npm licenses from package-lock.json; Python licenses as declared by installed "
                "distribution metadata (license register); never inferred",
            ),
        ],
    }
    body: Json = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": metadata,
        "components": components,
    }
    digest = hashlib.sha256(render(body).encode("utf-8")).hexdigest()
    body["serialNumber"] = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'cdos-sbom:' + digest)}"
    validate(body)
    return body


def validate(bom: Json) -> None:
    """Structural checks that do not need a JSON Schema library."""
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != SPEC_VERSION:
        raise SbomError("not a CycloneDX 1.6 document")
    if not re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", str(bom.get("serialNumber", ""))):
        raise SbomError("serialNumber must be a urn:uuid")
    refs: set[str] = set()
    for component in [bom["metadata"]["component"], *bom["components"]]:
        for key in ("type", "bom-ref", "name", "version", "purl"):
            if not isinstance(component.get(key), str) or not component[key]:
                raise SbomError(f"component missing {key}: {component.get('bom-ref')}")
        if component["bom-ref"] in refs:
            raise SbomError(f"duplicate bom-ref {component['bom-ref']}")
        refs.add(component["bom-ref"])
        if not PURL.fullmatch(component["purl"]):
            raise SbomError(f"invalid purl {component['purl']}")
        hashes = list(component.get("hashes", []))
        for reference in component.get("externalReferences", []):
            hashes.extend(reference.get("hashes", []))
        for item in hashes:
            length = HEX_LENGTHS.get(item.get("alg", ""))
            if length is None or not re.fullmatch(rf"[0-9a-f]{{{length}}}", item["content"]):
                raise SbomError(f"invalid hash on {component['bom-ref']}")
        for entry in component.get("licenses", []):
            if not (
                ("license" in entry and ({"id", "name"} & set(entry["license"])))
                or "expression" in entry
            ):
                raise SbomError(f"invalid license entry on {component['bom-ref']}")


def render(bom: Json) -> str:
    return json.dumps(bom, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--check", action="store_true", help="fail if the output is stale")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out = args.out if args.out is not None else root / DEFAULT_OUT
    try:
        text = render(build_sbom(root))
    except (SbomError, KeyError, OSError, tomllib.TOMLDecodeError, json.JSONDecodeError) as error:
        print(f"build_sbom: {error}", file=sys.stderr)
        return 2
    if args.check:
        current = out.read_text(encoding="utf-8") if out.is_file() else ""
        if current != text:
            print(f"build_sbom: {out} is out of date; run scripts/build_sbom.py", file=sys.stderr)
            return 1
        print(f"build_sbom: {out} is up to date")
        return 0
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"build_sbom: wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
