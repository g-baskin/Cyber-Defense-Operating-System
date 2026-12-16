"""Build the pinned NIST AI RMF 1.0 and AI 600-1 identifier catalogs (G0-07, AI-002, V17).

Traceability: ENG-029, ENG-039, AI-002, REG-10, S10a.

Inputs are the official PDFs and their ``pdftotext -layout`` (poppler) text, treated as untrusted
data. Each PDF must match its pinned size and SHA-256 before its text is read. Only identifiers
are kept; no framework text, titles or suggested-action wording is stored. NIST publications are
US government works (not subject to copyright in the US, 17 U.S.C. 105).

Usage:
    pdftotext -layout NIST.AI.100-1.pdf rmf.txt; pdftotext -layout NIST.AI.600-1.pdf gai.txt
    python -I scripts/ai_framework_import.py --rmf-pdf NIST.AI.100-1.pdf --rmf-text rmf.txt \
        --gai-pdf NIST.AI.600-1.pdf --gai-text gai.txt --retrieved 2026-12-16 [--out FILE]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

DEFAULT_OUT = Path("src/cdos/ai_assurance/data/ai-framework-identifiers-1.0.0.json")
RIGHTS = (
    "NIST publication: a work of the US government, not subject to copyright in the US "
    "(17 U.S.C. 105). Identifiers only; no framework text is stored or redistributed."
)
SOURCES: dict[str, dict[str, Any]] = {
    "nist-ai-rmf": {
        "edition": "1.0",
        "document_id": "NIST AI 100-1",
        "published": "2023-01",
        "doi": "https://doi.org/10.6028/NIST.AI.100-1",
        "source_url": "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf",
        "source_sha256": "7576edb531d9848825814ee88e28b1795d3a84b435b4b797d3670eafdc4a89f1",
        "source_bytes": 1946127,
        "identifier_kind": "subcategory",
    },
    "nist-ai-600-1": {
        "edition": "600-1",
        "document_id": "NIST AI 600-1",
        "published": "2024-07",
        "doi": "https://doi.org/10.6028/NIST.AI.600-1",
        "source_url": "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf",
        "source_sha256": "6e73620ab6b64e90ef2c04bf0e0d6246185a2f4b1b13cab0df494496cff89b6a",
        "source_bytes": 1174643,
        "identifier_kind": "suggested_action",
    },
}
_RMF = re.compile(r"\b(GOVERN|MAP|MEASURE|MANAGE) ([1-6])\.([0-9]{1,2})\b")
_GAI = re.compile(r"\b(GV|MP|MS|MG)-([1-6])\.([0-9]{1,2})-([0-9]{3})\b")
# Reviewed typesetting errors in the official text, mapped to the identifier the series implies.
_GAI_MISPRINTS = {"GV4.3--001": "GV-4.3-001"}
_FAMILY = {"GV": "GOVERN", "MP": "MAP", "MS": "MEASURE", "MG": "MANAGE"}


class ImportError_(ValueError):
    pass


def _verify(pdf: Path, framework_id: str) -> None:
    data = pdf.read_bytes()
    source = SOURCES[framework_id]
    if len(data) != source["source_bytes"]:
        raise ImportError_(f"{framework_id}: size {len(data)} != pinned {source['source_bytes']}")
    if hashlib.sha256(data).hexdigest() != source["source_sha256"]:
        raise ImportError_(f"{framework_id}: SHA-256 does not match the pin")


def _key(identifier: str) -> tuple[Any, ...]:
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"[-.]", identifier))


def rmf_identifiers(text: str) -> list[str]:
    found = {f"{f}-{a}.{b}" for f, a, b in _RMF.findall(text)}
    return sorted(found, key=_key)


def gai_identifiers(text: str, rmf: set[str]) -> tuple[list[str], list[dict[str, str]]]:
    found = {"-".join((f, f"{a}.{b}", n)) for f, a, b, n in _GAI.findall(text)}
    notes = []
    for raw, fixed in _GAI_MISPRINTS.items():
        if raw in text:
            if fixed in found:
                raise ImportError_(f"misprint {raw} and {fixed} both present")
            found.add(fixed)
            notes.append({"source_text": raw, "identifier": fixed, "reason": "typesetting error"})
    for identifier in found:
        family, sub, _ = identifier.split("-")
        if f"{_FAMILY[family]}-{sub}" not in rmf:
            raise ImportError_(f"{identifier} names no AI RMF 1.0 subcategory")
    return sorted(found, key=_key), notes


def _contiguous(identifiers: list[str], depth: int) -> None:
    groups: dict[str, list[int]] = {}
    for identifier in identifiers:
        head, last = identifier.rsplit("-" if depth == 3 else ".", 1)
        groups.setdefault(head, []).append(int(last))
    for head, numbers in groups.items():
        if sorted(numbers) != list(range(1, max(numbers) + 1)):
            raise ImportError_(f"gap in {head}: {sorted(numbers)}")


def build(args: argparse.Namespace) -> dict[str, Any]:
    _verify(args.rmf_pdf, "nist-ai-rmf")
    _verify(args.gai_pdf, "nist-ai-600-1")
    rmf = rmf_identifiers(args.rmf_text.read_text(encoding="utf-8"))
    gai, notes = gai_identifiers(args.gai_text.read_text(encoding="utf-8"), set(rmf))
    _contiguous(rmf, 2)
    _contiguous(gai, 3)
    catalogs = []
    for framework_id, ids, fixes in (("nist-ai-rmf", rmf, []), ("nist-ai-600-1", gai, notes)):
        catalogs.append(
            {
                "framework_id": framework_id,
                **SOURCES[framework_id],
                "retrieved_on": args.retrieved,
                "rights_note": RIGHTS,
                "extraction": "pdftotext -layout (poppler), fixed identifier pattern",
                "normalizations": fixes,
                "identifier_count": len(ids),
                "identifiers": ids,
            }
        )
    return {"schema": "cdos.ai-framework-identifiers/1", "catalog_version": "1.0.0",
            "catalogs": catalogs}  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("rmf-pdf", "rmf-text", "gai-pdf", "gai-text"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--retrieved", required=True)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    try:
        catalog = build(args)
    except (ImportError_, OSError, UnicodeDecodeError) as error:
        print(f"ai_framework_import: {error}", file=sys.stderr)
        return 2
    args.out.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
    counts = {c["framework_id"]: c["identifier_count"] for c in catalog["catalogs"]}
    print(f"ai_framework_import: wrote {args.out} {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
