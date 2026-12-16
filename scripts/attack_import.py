"""Build the minimized CDOS ATT&CK Enterprise subset from a pinned official STIX 2.1 bundle.

Traceability: G0-06, ENG-020, KNOW-001, DET-001 (applicability input only), REG-10, S10.

The bundle is treated as untrusted data: it is verified against the pinned SHA-256 before it is
parsed with the standard JSON decoder, and nothing in it is executed. The script runs offline
after the bundle has been downloaded. Long description prose, references, contributor lists and
relationship descriptions are not copied; only identifiers, names, short structured fields and the
canonical ATT&CK URL of each object are kept.

Usage:
    python -I scripts/attack_import.py PATH/TO/enterprise-attack-20.1.json --retrieved 2026-12-15
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

PIN = {
    "domain": "enterprise-attack",
    "version": "20.1",
    "repository": "https://github.com/mitre-attack/attack-stix-data",
    "tag": "v20.1",
    "commit": "f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7",
    "path": "enterprise-attack/enterprise-attack-20.1.json",
    "url": (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
        "f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7/enterprise-attack/enterprise-attack-20.1.json"
    ),
    "sha256": "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5",
    "size_bytes": 55277605,
    "stix_spec_version": "2.1",
    "terms_url": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
}

ATTRIBUTION = {
    "notice": (
        "© 2026 The MITRE Corporation. This work is reproduced and distributed with the "
        "permission of The MITRE Corporation."
    ),
    "license": (
        "The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license "
        "to use ATT&CK® for research, development, and commercial purposes. Any copy you make "
        "for such purposes is authorized provided that you reproduce MITRE's copyright "
        "designation and this license in any such copy."
    ),
    "disclaimer": (
        "MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and "
        "behaviors documented as part of its adversary model and framework of techniques. "
        'ATT&CK is provided on an "AS IS" basis without warranties; see the terms of use.'
    ),
    "trademark": "MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation.",
    "modification": (
        "Minimized subset produced by CDOS scripts/attack_import.py: identifiers, names, short "
        "structured fields and URLs only; descriptions and references omitted. Not endorsed by "
        "MITRE."
    ),
    "terms_url": PIN["terms_url"],
}

SCHEMA = "cdos.attack-subset/1"
MAX_BUNDLE_BYTES = 128 * 1024 * 1024
MAX_SHORT_TEXT = 300
MAX_CHANNEL_TEXT = 512  # source-native selector strings; longest in 20.1 is 356
ID_PATTERNS = {
    "tactic": re.compile(r"^TA\d{4}$"),
    "technique": re.compile(r"^T\d{4}(\.\d{3})?$"),
    "detection_strategy": re.compile(r"^DET\d{4}$"),
    "analytic": re.compile(r"^AN\d{4}$"),
    "data_component": re.compile(r"^DC\d{4}$"),
}


class ImportErrorBundle(Exception):
    """The bundle failed pin, structure or consistency checks."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _short(value: Any, field: str, limit: int = MAX_SHORT_TEXT) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ImportErrorBundle(f"invalid short text in {field}")
    return value


def _attack_ref(obj: dict[str, Any], kind: str) -> tuple[str, str]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            ext_id, url = ref.get("external_id"), ref.get("url")
            if not isinstance(ext_id, str) or not ID_PATTERNS[kind].match(ext_id):
                raise ImportErrorBundle(f"invalid {kind} id on {obj.get('id')}")
            if not isinstance(url, str) or not url.startswith("https://attack.mitre.org/"):
                raise ImportErrorBundle(f"invalid url on {ext_id}")
            return ext_id, url
    raise ImportErrorBundle(f"missing mitre-attack reference on {obj.get('id')}")


def _flags(obj: dict[str, Any]) -> tuple[bool, bool]:
    return bool(obj.get("revoked", False)), bool(obj.get("x_mitre_deprecated", False))


def _active(obj: dict[str, Any]) -> bool:
    revoked, deprecated = _flags(obj)
    return not revoked and not deprecated


def build_subset(bundle: dict[str, Any], retrieved: str) -> dict[str, Any]:
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ImportErrorBundle("not a STIX bundle")
    by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for obj in bundle["objects"]:
        if isinstance(obj, dict) and isinstance(obj.get("type"), str):
            by_type[obj["type"]].append(obj)

    collections = by_type["x-mitre-collection"]
    if len(collections) != 1 or collections[0].get("x_mitre_version") != PIN["version"]:
        raise ImportErrorBundle("collection version does not match the pin")
    collection = collections[0]
    matrices = [m for m in by_type["x-mitre-matrix"] if _active(m)]
    if len(matrices) != 1:
        raise ImportErrorBundle("expected exactly one active matrix")

    stix_to_attack: dict[str, str] = {}

    tactic_order = {ref: i + 1 for i, ref in enumerate(matrices[0].get("tactic_refs", []))}
    tactics = []
    for obj in by_type["x-mitre-tactic"]:
        if not _active(obj):
            continue
        ext_id, url = _attack_ref(obj, "tactic")
        if obj["id"] not in tactic_order:
            raise ImportErrorBundle(f"tactic {ext_id} is not in the matrix")
        tactics.append(
            {
                "id": ext_id,
                "name": _short(obj.get("name"), "tactic.name"),
                "shortname": _short(obj.get("x_mitre_shortname"), "tactic.shortname"),
                "order": tactic_order[obj["id"]],
                "url": url,
            }
        )
    tactic_shortnames = {t["shortname"] for t in tactics}

    relationships = [r for r in by_type["relationship"] if _active(r)]

    techniques_raw = by_type["attack-pattern"]
    for obj in techniques_raw:
        stix_to_attack[obj["id"]] = _attack_ref(obj, "technique")[0]
    parent_of: dict[str, str] = {}
    revoked_by: dict[str, str] = {}
    detects: dict[str, set[str]] = defaultdict(set)
    for rel in relationships:
        kind = rel.get("relationship_type")
        if kind == "subtechnique-of":
            parent_of[rel["source_ref"]] = rel["target_ref"]
        elif kind == "revoked-by" and rel["source_ref"].startswith("attack-pattern--"):
            revoked_by[rel["source_ref"]] = rel["target_ref"]
        elif kind == "detects" and rel["source_ref"].startswith("x-mitre-detection-strategy--"):
            detects[rel["source_ref"]].add(rel["target_ref"])

    techniques = []
    current_ids: set[str] = set()
    for obj in techniques_raw:
        ext_id, url = _attack_ref(obj, "technique")
        revoked, deprecated = _flags(obj)
        phases = sorted(
            {
                p["phase_name"]
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            }
        )
        if not revoked and not deprecated:
            if ext_id in current_ids:
                raise ImportErrorBundle(f"duplicate current technique {ext_id}")
            current_ids.add(ext_id)
            if not phases or not set(phases) <= tactic_shortnames:
                raise ImportErrorBundle(f"technique {ext_id} has unknown tactics")
        is_sub = bool(obj.get("x_mitre_is_subtechnique", False))
        parent = parent_of.get(obj["id"])
        parent_id = stix_to_attack.get(parent) if parent else None
        if is_sub and not revoked and not deprecated and parent_id != ext_id.split(".")[0]:
            raise ImportErrorBundle(f"sub-technique {ext_id} parent mismatch")
        techniques.append(
            {
                "id": ext_id,
                "name": _short(obj.get("name"), "technique.name"),
                "tactics": phases,
                "platforms": sorted(obj.get("x_mitre_platforms", [])),
                "is_subtechnique": is_sub,
                "parent_id": ext_id.split(".")[0] if is_sub else None,
                "revoked": revoked,
                "deprecated": deprecated,
                "revoked_by": stix_to_attack.get(revoked_by.get(obj["id"], "")),
                "url": url,
                "stix_id": obj["id"],
            }
        )

    components = []
    component_ids: dict[str, str] = {}
    for obj in by_type["x-mitre-data-component"]:
        ext_id, url = _attack_ref(obj, "data_component")
        component_ids[obj["id"]] = ext_id
        revoked, deprecated = _flags(obj)
        components.append(
            {
                "id": ext_id,
                "name": _short(obj.get("name"), "data_component.name"),
                "revoked": revoked,
                "deprecated": deprecated,
                "log_sources": sorted(
                    (
                        {
                            "name": _short(s.get("name"), "log_source.name"),
                            "channel": _short(
                                s.get("channel"), "log_source.channel", MAX_CHANNEL_TEXT
                            ),
                        }
                        for s in obj.get("x_mitre_log_sources", [])
                    ),
                    key=lambda s: (s["name"], s["channel"]),
                ),
                "url": url,
            }
        )

    analytics = []
    analytic_ids: dict[str, str] = {}
    for obj in by_type["x-mitre-analytic"]:
        ext_id, url = _attack_ref(obj, "analytic")
        analytic_ids[obj["id"]] = ext_id
        revoked, deprecated = _flags(obj)
        refs = []
        for s in obj.get("x_mitre_log_source_references", []):
            dc = component_ids.get(s.get("x_mitre_data_component_ref", ""))
            if dc is None:
                raise ImportErrorBundle(f"analytic {ext_id} references unknown data component")
            refs.append(
                {
                    "data_component_id": dc,
                    "name": _short(s.get("name"), "log_source.name"),
                    "channel": _short(s.get("channel"), "log_source.channel", MAX_CHANNEL_TEXT),
                }
            )
        analytics.append(
            {
                "id": ext_id,
                "platforms": sorted(obj.get("x_mitre_platforms", [])),
                "revoked": revoked,
                "deprecated": deprecated,
                "log_source_references": sorted(
                    refs, key=lambda r: (r["data_component_id"], r["name"], r["channel"])
                ),
                "url": url,
            }
        )

    strategies = []
    for obj in by_type["x-mitre-detection-strategy"]:
        ext_id, url = _attack_ref(obj, "detection_strategy")
        revoked, deprecated = _flags(obj)
        a_ids = []
        for ref in obj.get("x_mitre_analytic_refs", []):
            if ref not in analytic_ids:
                raise ImportErrorBundle(f"strategy {ext_id} references unknown analytic")
            a_ids.append(analytic_ids[ref])
        t_ids = sorted({stix_to_attack[t] for t in detects.get(obj["id"], set())})
        strategies.append(
            {
                "id": ext_id,
                "name": _short(obj.get("name"), "detection_strategy.name"),
                "revoked": revoked,
                "deprecated": deprecated,
                "analytic_ids": sorted(a_ids),
                "technique_ids": t_ids,
                "url": url,
            }
        )

    for t in techniques:
        del t["stix_id"]

    return {
        "schema": SCHEMA,
        "source": {
            **PIN,
            "attack_spec_version": collection.get("x_mitre_attack_spec_version"),
            "collection_modified": collection.get("modified"),
            "retrieved": retrieved,
            "data_requirement_model": "detection-strategy/analytic/data-component",
        },
        "attribution": ATTRIBUTION,
        "tactics": sorted(tactics, key=lambda t: t["order"]),
        "techniques": sorted(techniques, key=lambda t: (t["id"], t["revoked"], t["deprecated"])),
        "detection_strategies": sorted(strategies, key=lambda s: s["id"]),
        "analytics": sorted(analytics, key=lambda a: a["id"]),
        "data_components": sorted(components, key=lambda c: c["id"]),
    }


def serialize(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--retrieved", required=True, help="UTC retrieval date, YYYY-MM-DD")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "src/cdos/knowledge/attack/data",
    )
    args = parser.parse_args(argv)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.retrieved):
        parser.error("--retrieved must be YYYY-MM-DD")
    size = args.bundle.stat().st_size
    if size != PIN["size_bytes"] or size > MAX_BUNDLE_BYTES:
        print(f"bundle size {size} does not match pin", file=sys.stderr)
        return 2
    digest = sha256_file(args.bundle)
    if digest != PIN["sha256"]:
        print(f"bundle SHA-256 {digest} does not match pin", file=sys.stderr)
        return 2
    bundle = json.loads(args.bundle.read_bytes())
    try:
        document = build_subset(bundle, args.retrieved)
    except ImportErrorBundle as exc:
        print(f"import rejected: {exc}", file=sys.stderr)
        return 3
    data = serialize(document)
    name = f"enterprise-{PIN['version']}"
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / f"{name}.json").write_bytes(data)
    counts = {
        "tactics": len(document["tactics"]),
        "techniques_current": sum(
            1
            for t in document["techniques"]
            if not t["is_subtechnique"] and not t["revoked"] and not t["deprecated"]
        ),
        "subtechniques_current": sum(
            1
            for t in document["techniques"]
            if t["is_subtechnique"] and not t["revoked"] and not t["deprecated"]
        ),
        "techniques_revoked_or_deprecated": sum(
            1 for t in document["techniques"] if t["revoked"] or t["deprecated"]
        ),
        "detection_strategies": len(document["detection_strategies"]),
        "analytics": len(document["analytics"]),
        "data_components": len(document["data_components"]),
    }
    manifest: dict[str, Any] = {
        "schema": "cdos.attack-subset-manifest/1",
        "source": {
            k: document["source"][k]
            for k in (
                "domain",
                "version",
                "tag",
                "commit",
                "url",
                "sha256",
                "size_bytes",
                "retrieved",
            )
        },
        "output": {
            "file": f"{name}.json",
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
        },
        "counts": counts,
        "generator": "scripts/attack_import.py",
    }
    (args.output_dir / f"{name}.manifest.json").write_bytes(serialize(manifest))
    print(json.dumps(manifest["output"] | {"counts": counts}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
