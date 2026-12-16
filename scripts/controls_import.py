"""Build minimized CDOS control catalogs from pinned official NIST OSCAL catalogs.

Traceability: ENG-039, GRC-001, AI-002, KNOW-001/V12, REG-10/REG-11, S10.

Inputs are treated as untrusted data: each file must match its pinned size and SHA-256 before it
is parsed with the standard JSON decoder, and nothing in it is executed. The script runs offline
after download. Only identifiers, titles, hierarchy, withdrawn status and withdrawal targets are
kept. SP 800-53 statement, guidance, parameter and assessment text is omitted. CSF 2.0
subcategories carry no title of their own in the OSCAL catalog, so their one-sentence outcome
statement is kept as the title (NIST work, public domain in the US and CC0 worldwide).

Usage:
    python -I scripts/controls_import.py --csf CSF.json --sp800-53 SP80053.json \
        --retrieved 2026-12-15 [--out DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPOSITORY = "https://github.com/usnistgov/oscal-content"
COMMIT = "f0de6d8d8c059d374f15e0ae07508d82e370fc1d"
TAG = "v1.6.0"
RAW = f"https://raw.githubusercontent.com/usnistgov/oscal-content/{COMMIT}/"
RIGHTS = {
    "status": "public_domain_us_cc0_worldwide",
    "statement": (
        "NIST publications and the usnistgov/oscal-content repository are works of the United "
        "States government, in the public domain within the United States, with copyright and "
        "related rights waived worldwide under CC0 1.0 (repository LICENSE.md). No endorsement "
        "by NIST is implied. Third-party material referenced by the publications is not copied."
    ),
    "license_url": f"{REPOSITORY}/blob/{COMMIT}/LICENSE.md",
}

PINS: dict[str, dict[str, Any]] = {
    "nist-csf-2.0": {
        "framework": "nist-csf",
        "version": "2.0",
        "title": "NIST Cybersecurity Framework (CSF) 2.0",
        "path": "nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json",
        "sha256": "0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2",
        "size_bytes": 341930,
        "catalog_version": "1.2.1",
        "release_date": "2024-02-26",
        "reference_urls": [
            "https://doi.org/10.6028/NIST.CSWP.29",
            "https://www.nist.gov/cyberframework",
        ],
    },
    "nist-sp800-53-r5": {
        "framework": "nist-sp800-53",
        "version": "5.2.0",
        "title": "NIST SP 800-53 Rev. 5 Security and Privacy Controls (release 5.2.0)",
        "path": "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
        "sha256": "64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb",
        "size_bytes": 10448237,
        "catalog_version": "5.2.0",
        "release_date": "2025-08-27",
        "reference_urls": [
            "https://doi.org/10.6028/NIST.SP.800-53r5",
            "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        ],
    },
}

MAX_TITLE = 400
_CSF_FN = re.compile(r"^[A-Z]{2}$")
_CSF_CAT = re.compile(r"^[A-Z]{2}\.[A-Z]{2}$")
_CSF_SUB = re.compile(r"^[A-Z]{2}\.[A-Z]{2}-\d{2}$")
_SP_FAMILY = re.compile(r"^[a-z]{2}$")
_SP_LABEL = re.compile(r"^[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?$")


class ImportRejected(Exception):
    """The input failed pin, structure or consistency checks."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _title(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TITLE:
        raise ImportRejected(f"{where}: missing or oversized title")
    return " ".join(value.split())


def _withdrawn(item: dict[str, Any]) -> bool:
    return any(
        p.get("name") == "status" and p.get("value") == "withdrawn" for p in item.get("props", [])
    )


def _source(key: str, catalog: dict[str, Any], retrieved: str) -> dict[str, Any]:
    pin = PINS[key]
    meta = catalog["metadata"]
    if meta.get("version") != pin["catalog_version"]:
        raise ImportRejected(f"{key}: unexpected catalog version {meta.get('version')!r}")
    return {
        "framework": pin["framework"],
        "version": pin["version"],
        "title": pin["title"],
        "repository": REPOSITORY,
        "tag": TAG,
        "commit": COMMIT,
        "path": pin["path"],
        "url": RAW + pin["path"],
        "sha256": pin["sha256"],
        "size_bytes": pin["size_bytes"],
        "oscal_version": meta.get("oscal-version"),
        "catalog_last_modified": meta.get("last-modified"),
        "release_date": pin["release_date"],
        "reference_urls": pin["reference_urls"],
        "retrieved": retrieved,
    }


def build_csf(catalog: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for fn in catalog["groups"]:
        fid = fn.get("id", "")
        if fn.get("class") != "function" or not _CSF_FN.match(fid):
            raise ImportRejected(f"csf: bad function {fid!r}")
        out.append(_entry(fid, "function", _title(fn.get("title"), fid), None, fn))
        for cat in fn.get("controls", []):
            cid = cat.get("id", "")
            if cat.get("class") != "category" or not _CSF_CAT.match(cid) or cid[:2] != fid:
                raise ImportRejected(f"csf: bad category {cid!r}")
            out.append(_entry(cid, "category", _title(cat.get("title"), cid), fid, cat))
            for sub in cat.get("controls", []):
                sid = sub.get("id", "")
                if sub.get("class") != "subcategory" or not _CSF_SUB.match(sid):
                    raise ImportRejected(f"csf: bad subcategory {sid!r}")
                if not sid.startswith(cid + "-") or sub.get("controls"):
                    raise ImportRejected(f"csf: subcategory hierarchy mismatch {sid!r}")
                statements = [p for p in sub.get("parts", []) if p.get("name") == "statement"]
                if len(statements) != 1:
                    raise ImportRejected(f"csf: {sid} needs exactly one statement")
                title = _title(statements[0].get("prose"), sid)
                out.append(_entry(sid, "subcategory", title, cid, sub))
    return out


def _entry(
    cid: str,
    kind: str,
    title: str,
    parent: str | None,
    item: dict[str, Any],
    to: list[str] | None = None,
) -> dict[str, Any]:
    withdrawn = _withdrawn(item)
    if to is None:
        to = sorted(
            {
                str(link["href"]).lstrip("#")
                for link in item.get("links", [])
                if link.get("rel") in ("incorporated_into", "moved_to")
            }
        )
    if to and not withdrawn:
        raise ImportRejected(f"{cid}: withdrawal target on a current item")
    return {
        "id": cid,
        "kind": kind,
        "title": title,
        "parent": parent,
        "withdrawn": withdrawn,
        "withdrawn_to": to,
    }


def _sp_label(item: dict[str, Any]) -> str:
    labels = [
        p["value"]
        for p in item.get("props", [])
        if p.get("name") == "label" and "class" not in p and isinstance(p.get("value"), str)
    ]
    if len(labels) != 1 or not _SP_LABEL.match(labels[0]):
        raise ImportRejected(f"sp800-53: bad label for {item.get('id')!r}")
    return str(labels[0])


def build_sp80053(catalog: dict[str, Any]) -> list[dict[str, Any]]:
    oscal_to_label: dict[str, str] = {}
    pending: list[tuple[dict[str, Any], str, str, str, dict[str, Any]]] = []
    out: list[dict[str, Any]] = []
    for fam in catalog["groups"]:
        fid = fam.get("id", "")
        if fam.get("class") != "family" or not _SP_FAMILY.match(fid):
            raise ImportRejected(f"sp800-53: bad family {fid!r}")
        label = fid.upper()
        oscal_to_label[fid] = label
        out.append(_entry(label, "family", _title(fam.get("title"), fid), None, {}))
        for ctl in fam.get("controls", []):
            clabel = _sp_label(ctl)
            if ctl.get("class") != "SP800-53" or not clabel.startswith(label + "-"):
                raise ImportRejected(f"sp800-53: control hierarchy mismatch {clabel!r}")
            oscal_to_label[ctl["id"]] = clabel
            pending.append((ctl, clabel, "control", label, {}))
            for enh in ctl.get("controls", []):
                elabel = _sp_label(enh)
                if enh.get("class") != "SP800-53-enhancement" or not elabel.startswith(
                    clabel + "("
                ):
                    raise ImportRejected(f"sp800-53: enhancement mismatch {elabel!r}")
                if enh.get("controls"):
                    raise ImportRejected(f"sp800-53: unexpected depth under {elabel!r}")
                oscal_to_label[enh["id"]] = elabel
                pending.append((enh, elabel, "enhancement", clabel, {}))
    for item, lab, kind, parent, _ in pending:
        targets: set[str] = set()
        for link in item.get("links", []):
            if link.get("rel") not in ("incorporated-into", "moved-to"):
                continue
            ref = str(link["href"]).lstrip("#").split("_", 1)[0]
            if ref not in oscal_to_label:
                raise ImportRejected(f"sp800-53: dangling withdrawal target from {lab!r}")
            targets.add(oscal_to_label[ref])
        out.append(_entry(lab, kind, _title(item.get("title"), lab), parent, item, sorted(targets)))
    return out


def check_csf_targets(entries: list[dict[str, Any]]) -> None:
    ids = {e["id"] for e in entries}
    for e in entries:
        missing = [t for t in e["withdrawn_to"] if t not in ids]
        if missing:
            raise ImportRejected(f"csf: dangling withdrawal target from {e['id']!r}")


def serialize(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def build(key: str, raw: bytes, retrieved: str) -> dict[str, Any]:
    pin = PINS[key]
    if len(raw) != pin["size_bytes"] or sha256_bytes(raw) != pin["sha256"]:
        raise ImportRejected(f"{key}: size or SHA-256 does not match the pin")
    catalog = json.loads(raw)["catalog"]
    if key == "nist-csf-2.0":
        entries = build_csf(catalog)
        check_csf_targets(entries)
    else:
        entries = build_sp80053(catalog)
    if len({e["id"] for e in entries}) != len(entries):
        raise ImportRejected(f"{key}: duplicate identifiers")
    return {
        "schema": "cdos.control-catalog/1",
        "catalog_id": key,
        "source": _source(key, catalog, retrieved),
        "rights": RIGHTS,
        "controls": entries,
    }


def counts(document: dict[str, Any]) -> dict[str, int]:
    result: dict[str, int] = {}
    for e in document["controls"]:
        k = f"{e['kind']}_{'withdrawn' if e['withdrawn'] else 'current'}"
        result[k] = result.get(k, 0) + 1
    return dict(sorted(result.items()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--csf", type=Path, required=True)
    parser.add_argument("--sp800-53", dest="sp80053", type=Path, required=True)
    parser.add_argument("--retrieved", required=True)
    default_out = Path(__file__).resolve().parent.parent / "src/cdos/knowledge/controls/data"
    parser.add_argument("--out", type=Path, default=default_out)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.retrieved):
        parser.error("--retrieved must be YYYY-MM-DD")
    manifest: dict[str, Any] = {
        "schema": "cdos.control-catalog-manifest/1",
        "generator": "scripts/controls_import.py",
        "catalogs": {},
    }
    outputs: dict[str, bytes] = {}
    for key, path in (("nist-csf-2.0", args.csf), ("nist-sp800-53-r5", args.sp80053)):
        if path.stat().st_size != PINS[key]["size_bytes"]:
            print(f"import rejected: {key}: size does not match the pin", file=sys.stderr)
            return 3
        try:
            document = build(key, path.read_bytes(), args.retrieved)
        except (ImportRejected, KeyError, TypeError, ValueError) as exc:
            print(f"import rejected: {exc}", file=sys.stderr)
            return 3
        data = serialize(document)
        name = f"{key}.json"
        outputs[name] = data
        manifest["catalogs"][key] = {
            "file": name,
            "sha256": sha256_bytes(data),
            "size_bytes": len(data),
            "source_sha256": PINS[key]["sha256"],
            "counts": counts(document),
        }
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in outputs.items():
        (args.out / name).write_bytes(data)
    (args.out / "manifest.json").write_bytes(serialize(manifest))
    print(json.dumps(manifest["catalogs"], indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
