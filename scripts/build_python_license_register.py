"""Build (or with --check, verify) the Python license register from installed metadata (S10a).

Traceability: ENG-026, REG-08/REG-10, S10a.

For every package in ``uv.lock`` the register records the license the installed distribution
declares, read with ``importlib.metadata`` from the locked environment (``uv sync --locked``).
Precedence: ``License-Expression`` (PEP 639), then a one-line ``License`` field, then
``License ::`` trove classifiers. A package that is not installed here (for example a
platform-only dependency) or declares nothing stays ``unknown``. Nothing is fetched or guessed.
The installed version must equal the locked version, otherwise the build fails.

Usage:
    python scripts/build_python_license_register.py [--root .] [--check]
"""

from __future__ import annotations

import argparse
import importlib.metadata as metadata
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

DEFAULT_OUT = Path("docs/assurance/python-license-register.json")
RECORD_FORMAT = "cdos.assurance.python-license-register/v1"
UNKNOWN = "unknown"
MAX_LICENSE_FIELD = 64


class RegisterError(ValueError):
    """Raised when the environment does not match the lock file."""


def declared_licenses(meta: Any) -> tuple[list[str], str]:
    expression = (meta.get("License-Expression") or "").strip()
    if expression:
        return [expression], "License-Expression"
    field = (meta.get("License") or "").strip()
    if field and "\n" not in field and len(field) <= MAX_LICENSE_FIELD and field != "UNKNOWN":
        return [field], "License"
    classifiers = sorted(
        {
            value.split(" :: ")[-1]
            for value in meta.get_all("Classifier") or []
            if value.startswith("License :: ") and value.count(" :: ") >= 2
        }
    )
    if classifiers:
        return classifiers, "classifier"
    return [], UNKNOWN


def build_register(root: Path) -> dict[str, Any]:
    lock = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))
    entries = []
    for package in lock["package"]:
        if "editable" in package.get("source", {}):
            continue
        name, version = package["name"], package["version"]
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            entries.append(
                {"name": name, "version": version, "licenses": [], "source": "not installed"}
            )
            continue
        if dist.version != version:
            raise RegisterError(f"{name}: installed {dist.version} != locked {version}")
        licenses, source = declared_licenses(dist.metadata)
        entries.append({"name": name, "version": version, "licenses": licenses, "source": source})
    entries.sort(key=lambda entry: entry["name"])
    return {
        "record_format": RECORD_FORMAT,
        "policy": "declared by installed distribution metadata; not a legal review",
        "packages": entries,
    }


def render(register: dict[str, Any]) -> str:
    return json.dumps(register, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--check", action="store_true", help="fail if the register is stale")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out = root / DEFAULT_OUT
    try:
        text = render(build_register(root))
    except (RegisterError, KeyError, OSError, tomllib.TOMLDecodeError) as error:
        print(f"build_python_license_register: {error}", file=sys.stderr)
        return 2
    if args.check:
        if not out.is_file() or out.read_text(encoding="utf-8") != text:
            print(f"build_python_license_register: {out} is out of date", file=sys.stderr)
            return 1
        print(f"build_python_license_register: {out} is up to date")
        return 0
    out.write_text(text, encoding="utf-8")
    print(f"build_python_license_register: wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
