"""Record release artifact hashes and release-evidence inputs in one deterministic manifest.

Traceability: ENG-026, REG-08, S08a/S08c (artifact-to-commit trace), S08d (planned only).

Hashes (SHA-256) every wheel and sdist in ``--dist`` (``uv build`` output), every file in
``--web-dist`` (``npm run build`` output, plus one tree digest), the lock files, the SBOM and
the generated traceability matrix (``--traceability``). Optional ``--scan NAME=PATH`` entries
record scan output digests and a parsed vulnerability count for ``pip-audit`` and
``npm audit`` JSON; a scan that is not supplied is recorded as ``not available``. No signing
happens here: the signing/provenance path is recorded as planned. Output is deterministic
(sorted, no timestamp).

Usage:
    python scripts/release_manifest.py --dist dist --web-dist web/dist \
        [--commit SHA] [--scan pip-audit=pip-audit.json] [--scan npm-audit=npm-audit.json] \
        [--out release-manifest.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tomllib
from pathlib import Path
from typing import Any

FORMAT = "cdos-release-evidence/1"
INPUTS = (
    "uv.lock",
    "requirements.lock",
    "web/package-lock.json",
    "docs/assurance/sbom.cdx.json",
)
KNOWN_SCANS = ("pip-audit", "npm-audit")
SIGNING = {
    "status": "planned",
    "method": "GitHub artifact attestations (Sigstore-backed SLSA build provenance) via "
    "actions/attest-build-provenance, verified with `gh attestation verify`",
    "not_done_because": "requires the workflow permissions `id-token: write` and "
    "`attestations: write`, which widen the read-only CI token; enabling them needs maintainer "
    "approval and a release workflow separate from pull-request CI",
    "current_integrity": "SHA-256 digests in this manifest only; digests identify bytes and do "
    "not prove who built them",
}
LIMITATIONS = (
    "Unsigned: no signature or provenance attestation is produced yet.",
    "Python package licenses are not recorded in uv.lock and remain unknown in the SBOM.",
    "Scan results are time-bound tool output, not a guarantee of no vulnerabilities.",
    "Not independently reviewed; not a release approval.",
)

Json = dict[str, Any]


class ManifestError(ValueError):
    """Raised when required release inputs are missing or malformed."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _file_entry(path: Path, relative_to: Path, kind: str) -> Json:
    return {
        "kind": kind,
        "path": path.relative_to(relative_to).as_posix(),
        "sha256": sha256_file(path),
        "size": path.stat().st_size,
    }


def python_artifacts(dist: Path) -> list[Json]:
    if not dist.is_dir():
        raise ManifestError(f"{dist} does not exist; run `uv build` first")
    entries = []
    for path in sorted(dist.iterdir()):
        if path.suffix == ".whl":
            entries.append(_file_entry(path, dist, "wheel"))
        elif path.name.endswith(".tar.gz"):
            entries.append(_file_entry(path, dist, "sdist"))
    kinds = {entry["kind"] for entry in entries}
    if kinds != {"wheel", "sdist"}:
        raise ManifestError(f"{dist} must contain a wheel and an sdist, found {sorted(kinds)}")
    return entries


def web_artifacts(web_dist: Path) -> tuple[list[Json], str]:
    index = web_dist / "index.html"
    if not index.is_file():
        raise ManifestError(f"{web_dist} has no index.html; run `npm run build` first")
    entries = []
    for path in sorted(p for p in web_dist.rglob("*") if p.is_file()):
        if path.is_symlink():
            raise ManifestError(f"{path} is a symlink; release trees must contain regular files")
        entries.append(_file_entry(path, web_dist, "web"))
    tree = hashlib.sha256()
    for entry in entries:
        tree.update(f"{entry['path']}\0{entry['sha256']}\n".encode())
    return entries, tree.hexdigest()


def scan_summary(name: str, path: Path) -> Json:
    entry: Json = {"name": name, "path": path.name, "sha256": sha256_file(path)}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {**entry, "status": "unparsed", "vulnerabilities": None}
    count: int | None = None
    if (
        name == "pip-audit"
        and isinstance(data, dict)
        and isinstance(data.get("dependencies"), list)
    ):
        count = sum(len(dep.get("vulns", [])) for dep in data["dependencies"])
    elif name == "npm-audit" and isinstance(data, dict):
        totals = data.get("metadata", {}).get("vulnerabilities", {})
        if isinstance(totals, dict) and isinstance(totals.get("total"), int):
            count = totals["total"]
    status = "unparsed" if count is None else ("findings" if count else "no known vulnerabilities")
    return {**entry, "status": status, "vulnerabilities": count}


def build_manifest(
    root: Path,
    dist: Path,
    web_dist: Path,
    commit: str,
    scans: dict[str, Path],
    traceability: Path | None = None,
) -> Json:
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    inputs = []
    for relative in INPUTS:
        path = root / relative
        if not path.is_file():
            raise ManifestError(f"missing release input {relative}")
        inputs.append({"path": relative, "sha256": sha256_file(path)})
    if traceability is not None:
        if not traceability.is_file():
            raise ManifestError(f"traceability output not found: {traceability}")
        # Generated per commit by scripts/build_traceability.py; not a committed file.
        inputs.append({"path": "generated:traceability.json", "sha256": sha256_file(traceability)})
    web_entries, web_tree = web_artifacts(web_dist)
    scan_entries = []
    for name in sorted(set(KNOWN_SCANS) | set(scans)):
        scan_path = scans.get(name)
        if scan_path is None:
            scan_entries.append({"name": name, "status": "not available"})
        elif not scan_path.is_file():
            raise ManifestError(f"scan output for {name} not found: {scan_path}")
        else:
            scan_entries.append(scan_summary(name, scan_path))
    return {
        "format": FORMAT,
        "project": {"name": project["name"], "version": project["version"]},
        "commit": commit,
        "artifacts": python_artifacts(dist) + web_entries,
        "web_dist_tree_sha256": web_tree,
        "inputs": inputs,
        "scans": scan_entries,
        "signing": SIGNING,
        "limitations": list(LIMITATIONS),
    }


def render(manifest: Json) -> str:
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def _parse_scans(values: list[str]) -> dict[str, Path]:
    scans: dict[str, Path] = {}
    for value in values:
        name, separator, path = value.partition("=")
        if not separator or not name or not path:
            raise ManifestError(f"--scan expects NAME=PATH, got {value!r}")
        scans[name] = Path(path)
    return scans


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    parser.add_argument("--web-dist", type=Path, default=Path("web/dist"))
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", "unknown"))
    parser.add_argument("--scan", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--traceability", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=Path("release-manifest.json"))
    args = parser.parse_args(argv)
    try:
        manifest = build_manifest(
            args.root.resolve(),
            args.dist,
            args.web_dist,
            args.commit,
            _parse_scans(args.scan),
            args.traceability,
        )
    except (ManifestError, OSError, KeyError, tomllib.TOMLDecodeError) as error:
        print(f"release_manifest: {error}", file=sys.stderr)
        return 2
    args.out.write_text(render(manifest), encoding="utf-8")
    print(f"release_manifest: wrote {args.out} ({len(manifest['artifacts'])} artifacts)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
