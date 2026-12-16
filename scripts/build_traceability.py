"""Generate the CDOS requirement/test/evidence traceability matrix.

Traceability: ENG-026, REG-08/REG-11, S08, S11.

Inputs (read-only): ``docs/ENGINEERING-BACKLOG.md`` (task table, requirement matrix and REG
table), ``docs/VALIDATION-PLAN.md`` (V, S and A test rows) and ``evidence/manifests/*.json``.
Outputs: ``TRACEABILITY.md`` and ``traceability.json`` in ``--out-dir`` (default
``build/assurance/``, git-ignored). The matrix is not committed: every package adds manifests,
so a committed copy would always be stale and conflict between pull requests. CI generates it and
uploads it as an artifact; that artifact is the authoritative copy for a given commit.

Status rules. A test with at least one ``pass`` manifest has *pass evidence*; that is a local
tested result for the manifest's stated scope, never independent verification or acceptance,
and no output says "verified". Any ``fail`` manifest makes the test ``fail``. Only ``blocked`` or
``not_run`` manifests leave it ``blocked``/``not_run``. Pass evidence is only *partial* when a
``blocked``/``not_run`` manifest sits beside the pass, or when the validation plan names sub-cases
(for example S01a-S01e) that no pass manifest covers; a manifest for the bare test ID covers no
specific sub-case. No manifest is ``no_evidence``. A
requirement takes the worst status of its tests; a requirement with no test is ``no_test``.
Gaps are listed explicitly. Output is deterministic and contains no timestamps.

Supersession. Historic manifests are never edited. A later manifest may list earlier manifest
file names in ``supersedes``; a superseded manifest stays listed but no longer counts toward
status or task counts. It must exist, share the superseding manifest's base test ID and not be a
``fail`` (a failure is only cleared by review, never by a newer local run); otherwise it is a
structural error.

Exit codes: 0 written; 1 written but structural errors found (a manifest names a test that is not
in the validation plan or an unknown ENG task); 2 inputs could not be parsed (including an invalid
manifest status). Missing evidence is reported as a gap, not an error.

Usage:
    python scripts/build_traceability.py [--root .] [--out-dir build/assurance]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

BACKLOG = Path("docs/ENGINEERING-BACKLOG.md")
PLAN = Path("docs/VALIDATION-PLAN.md")
MANIFESTS = Path("evidence/manifests")
OUT_DIR = Path("build/assurance")
OUT_MD = "TRACEABILITY.md"
OUT_JSON = "traceability.json"
STRUCTURAL_GAPS = (
    "manifests_with_unknown_test",
    "manifests_with_unknown_task",
    "tests_not_in_validation_plan",
    "invalid_supersessions",
)

TEST_TOKEN = re.compile(r"\b([VSA])(\d{2})[a-z]*(?:/[a-z]\b)*(?:\s*[–-]\s*([VSA])?(\d{2})\b)?")
TASK_ROW = re.compile(r"^\|\s*(ENG-\d{3})\s*\|")
FUNCTIONAL_REQ = re.compile(r"\b((?:TEL|KNOW|DET|UI|OPS|AI)-\d{3})\b")
REG_ID = re.compile(r"\bREG-(\d{2})\b")
ENG_NUMBER = re.compile(r"\b(?:ENG-)?(\d{3})\b")
# Worst first. Lower index = worse.
ORDER = (
    "fail",
    "no_test",
    "no_evidence",
    "blocked",
    "not_run",
    "not_applicable",
    "partial_pass_evidence",
    "pass_evidence",
)
LABELS = {
    "fail": "FAIL",
    "no_test": "GAP: no test mapped",
    "no_evidence": "GAP: no evidence manifest",
    "blocked": "blocked",
    "not_run": "not run",
    "not_applicable": "not applicable",
    "partial_pass_evidence": "partial pass evidence (some sub-cases or manifests not passed)",
    "pass_evidence": "pass evidence (not independently verified)",
}

Json = dict[str, Any]


class TraceabilityError(ValueError):
    """Raised when an input document cannot be parsed."""


@dataclass(frozen=True)
class Manifest:
    file: str
    test_id: str
    base: str
    status: str
    tasks: tuple[str, ...]
    requirements: tuple[str, ...]
    supersedes: tuple[str, ...] = ()


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def test_ids(text: str) -> list[str]:
    """Expand test references such as ``V00–V15``, ``A02/A07`` or ``S01a/e`` to base IDs."""
    found: set[str] = set()
    for match in TEST_TOKEN.finditer(text):
        prefix, start, end_prefix, end = match.groups()
        if end is not None and (end_prefix in (None, prefix)):
            low, high = int(start), int(end)
            if high < low:
                raise TraceabilityError(f"descending test range in {match.group(0)!r}")
            found.update(f"{prefix}{number:02d}" for number in range(low, high + 1))
        else:
            found.add(f"{prefix}{start}")
    return sorted(found)


def functional_requirements(text: str) -> list[str]:
    ids: set[str] = set()
    for match in re.finditer(r"\b((?:TEL|KNOW|DET|UI|OPS|AI))-(\d{3})((?:/\d{3})*)", text):
        prefix, first, rest = match.groups()
        ids.add(f"{prefix}-{first}")
        ids.update(f"{prefix}-{number}" for number in rest.split("/") if number)
    return sorted(ids)


def _section(text: str, heading: str) -> list[str]:
    lines = text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.startswith(heading))
    except StopIteration as error:
        raise TraceabilityError(f"missing section {heading!r}") from error
    out = []
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        out.append(line)
    return out


def parse_backlog(text: str) -> tuple[Json, Json]:
    tasks: Json = {}
    for line in text.splitlines():
        match = TASK_ROW.match(line)
        if match is None:
            continue
        cells = _cells(line)
        if len(cells) < 6:
            raise TraceabilityError(f"task row has {len(cells)} cells: {match.group(1)}")
        tasks[match.group(1)] = {
            "id": match.group(1),
            "gate": cells[1],
            "tests": test_ids(cells[-1]),
        }
    if not tasks:
        raise TraceabilityError("no ENG task rows found in the backlog")

    requirements: Json = {}
    for line in _section(text, "## 3. Traceability matrix"):
        if not line.startswith("|") or line.startswith("| ---") or "PRD requirement" in line:
            continue
        cells = _cells(line)
        ids = functional_requirements(cells[0])
        if len(cells) < 3 or not ids:
            continue
        requirement = ids[0]
        requirements[requirement] = {
            "id": requirement,
            "title": cells[0][len(requirement) :].strip(),
            "tasks": sorted(f"ENG-{n}" for n in ENG_NUMBER.findall(cells[1])),
            "tests": test_ids(cells[2]),
        }
    for line in _section(text, "## 4. Regulated design traceability"):
        match = re.match(r"^\|\s*REG-(\d{2})\s+([^|]*)\|", line)
        if match is None:
            continue
        cells = _cells(line)
        requirement = f"REG-{match.group(1)}"
        requirements[requirement] = {
            "id": requirement,
            "title": match.group(2).strip(),
            "tasks": sorted(f"ENG-{n}" for n in ENG_NUMBER.findall(cells[1])),
            "tests": test_ids(cells[2]),
        }
    if not requirements:
        raise TraceabilityError("no requirement rows found in the backlog matrix")
    return tasks, requirements


def parse_plan(text: str) -> Json:
    tests: Json = {}
    for line in text.splitlines():
        match = re.match(r"^\|\s*([VSA]\d{2})\s*\|", line)
        if match is None:
            continue
        cells = _cells(line)
        test_id = match.group(1)
        linked = functional_requirements(cells[1]) + [f"REG-{n}" for n in REG_ID.findall(cells[1])]
        subcases = sorted(
            {f"{test_id}{letter}" for letter in re.findall(rf"\b{test_id}([a-z])\b", line)}
        )
        tests[test_id] = {"id": test_id, "requirements": sorted(set(linked)), "subcases": subcases}
    if not tests:
        raise TraceabilityError("no test rows found in the validation plan")
    return tests


def load_manifests(root: Path) -> list[Manifest]:
    """Load manifests; recorded paths are relative to the repository root."""
    manifests = []
    for path in sorted((root / MANIFESTS).glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        test_id = str(data.get("test_id", ""))
        base = re.match(r"^([VSA]\d{2})", test_id)
        manifests.append(
            Manifest(
                file=f"{MANIFESTS.as_posix()}/{path.name}",
                test_id=test_id,
                base=base.group(1) if base else "",
                status=str(data.get("status", "")),
                tasks=tuple(sorted(data.get("engineering_task_ids", []))),
                requirements=tuple(sorted(data.get("requirement_ids", []))),
                supersedes=tuple(sorted(data.get("supersedes", []))),
            )
        )
    return manifests


def test_status(manifests: Iterable[Manifest], subcases: Iterable[str] = ()) -> str:
    evidence = list(manifests)
    statuses = {manifest.status for manifest in evidence}
    if not statuses:
        return "no_evidence"
    if "fail" in statuses:
        return "fail"
    if "pass" in statuses:
        passed = {m.test_id for m in evidence if m.status == "pass"}
        uncovered = set(subcases) - passed
        if statuses & {"blocked", "not_run"} or uncovered:
            return "partial_pass_evidence"
        return "pass_evidence"
    for status in ("blocked", "not_run", "not_applicable"):
        if status in statuses:
            return status
    raise TraceabilityError(f"unknown manifest status set {sorted(statuses)}")


def worst(statuses: Iterable[str]) -> str:
    return min(statuses, key=ORDER.index, default="no_test")


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(root: Path) -> Json:
    tasks, requirements = parse_backlog((root / BACKLOG).read_text(encoding="utf-8"))
    plan = parse_plan((root / PLAN).read_text(encoding="utf-8"))
    manifests = load_manifests(root) if (root / MANIFESTS).is_dir() else []
    for manifest in manifests:
        if manifest.status not in {"pass", "fail", "blocked", "not_run", "not_applicable"}:
            raise TraceabilityError(f"{manifest.file}: invalid status {manifest.status!r}")

    by_name = {Path(m.file).name: m for m in manifests}
    superseded_by: dict[str, str] = {}
    invalid_supersessions = []
    for manifest in manifests:
        for name in manifest.supersedes:
            target = by_name.get(name)
            if target is None or target is manifest or target.base != manifest.base:
                invalid_supersessions.append(f"{manifest.file} -> {name}")
            elif target.status == "fail":
                invalid_supersessions.append(f"{manifest.file} -> {name} (fail)")
            else:
                superseded_by.setdefault(target.file, manifest.file)
    active = [m for m in manifests if m.file not in superseded_by]

    by_test: dict[str, list[Manifest]] = {}
    all_by_test: dict[str, list[Manifest]] = {}
    for manifest in active:
        by_test.setdefault(manifest.base, []).append(manifest)
    for manifest in manifests:
        all_by_test.setdefault(manifest.base, []).append(manifest)

    referenced = set(plan)
    for item in [*tasks.values(), *requirements.values()]:
        referenced.update(item["tests"])
    test_rows = []
    for test_id in sorted(referenced):
        evidence = by_test.get(test_id, [])
        test_rows.append(
            {
                "id": test_id,
                "in_validation_plan": test_id in plan,
                "requirements": plan.get(test_id, {}).get("requirements", []),
                "subcases": plan.get(test_id, {}).get("subcases", []),
                "status": test_status(evidence, plan.get(test_id, {}).get("subcases", [])),
                "subcases_with_pass": sorted({m.test_id for m in evidence if m.status == "pass"}),
                "manifests": [
                    {
                        "file": m.file,
                        "test_id": m.test_id,
                        "status": m.status,
                        **(
                            {"superseded_by": superseded_by[m.file]}
                            if m.file in superseded_by
                            else {}
                        ),
                    }
                    for m in all_by_test.get(test_id, [])
                ],
            }
        )
    status_of = {row["id"]: row["status"] for row in test_rows}

    requirement_rows = []
    for requirement in sorted(requirements.values(), key=lambda item: item["id"]):
        statuses = [status_of[test] for test in requirement["tests"]]
        requirement_rows.append(
            {**requirement, "status": worst(statuses) if statuses else "no_test"}
        )

    task_rows = []
    for task in sorted(tasks.values(), key=lambda item: item["id"]):
        own = [m for m in active if task["id"] in m.tasks]
        counts: dict[str, int] = {}
        for manifest in own:
            counts[manifest.status] = counts.get(manifest.status, 0) + 1
        task_rows.append({**task, "manifest_counts": dict(sorted(counts.items()))})

    known_tasks = set(tasks)
    gaps = {
        "requirements_without_test": [
            r["id"] for r in requirement_rows if r["status"] == "no_test"
        ],
        "tests_without_evidence": [t["id"] for t in test_rows if t["status"] == "no_evidence"],
        "tests_not_in_validation_plan": [t["id"] for t in test_rows if not t["in_validation_plan"]],
        "manifests_with_unknown_test": sorted(m.file for m in manifests if m.base not in plan),
        "manifests_with_unknown_task": sorted(
            m.file for m in manifests if any(task not in known_tasks for task in m.tasks)
        ),
        "g1_g3_tasks_without_manifest": [
            t["id"]
            for t in task_rows
            if re.match(r"^G[123]", t["gate"]) and not t["manifest_counts"]
        ],
        "failing_tests": [t["id"] for t in test_rows if t["status"] == "fail"],
        "invalid_supersessions": sorted(invalid_supersessions),
    }
    summary = {
        "requirements": len(requirement_rows),
        "requirements_by_status": _count(r["status"] for r in requirement_rows),
        "tests": len(test_rows),
        "tests_by_status": _count(t["status"] for t in test_rows),
        "manifests": len(manifests),
        "manifests_by_status": _count(m.status for m in active),
        "manifests_superseded": len(superseded_by),
        "tasks": len(task_rows),
    }
    inputs = [
        {"path": BACKLOG.as_posix(), "sha256": _digest(root / BACKLOG)},
        {"path": PLAN.as_posix(), "sha256": _digest(root / PLAN)},
        *[{"path": m.file, "sha256": _digest(root / m.file)} for m in manifests],
    ]
    return {
        "format": "cdos-traceability/1",
        "status_rules": "pass_evidence = at least one pass manifest for the stated scope; "
        "not independent verification, acceptance or certification",
        "summary": summary,
        "gaps": gaps,
        "requirements": requirement_rows,
        "tests": test_rows,
        "tasks": task_rows,
        "inputs": inputs,
    }


def _count(values: Iterable[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def _join(items: Iterable[str]) -> str:
    values = list(items)
    return ", ".join(values) if values else "none"


def render_markdown(data: Json) -> str:
    lines = [
        "# CDOS traceability matrix",
        "",
        "Generated by `scripts/build_traceability.py` from the engineering backlog, validation "
        "plan and evidence manifests. Do not edit by hand; run the script and commit the result.",
        "",
        "**Pass evidence is not verification.** A test shows pass evidence when at least one "
        "manifest records a local `pass` for its stated scope. Nothing here is independently "
        "reviewed, accepted or certified.",
        "",
        "## Summary",
        "",
        f"- Requirements: {data['summary']['requirements']} "
        f"({_join(f'{k} {v}' for k, v in data['summary']['requirements_by_status'].items())})",
        f"- Tests referenced: {data['summary']['tests']} "
        f"({_join(f'{k} {v}' for k, v in data['summary']['tests_by_status'].items())})",
        f"- Evidence manifests: {data['summary']['manifests']} "
        f"({_join(f'{k} {v}' for k, v in data['summary']['manifests_by_status'].items())})",
        f"- Superseded manifests (kept, not counted): {data['summary']['manifests_superseded']}",
        f"- Engineering tasks: {data['summary']['tasks']}",
        "",
        "## Gaps",
        "",
    ]
    for key, values in data["gaps"].items():
        lines.append(f"- **{key.replace('_', ' ')}:** {_join(values)}")
    lines += [
        "",
        "## Requirements",
        "",
        "| Requirement | Tasks | Tests | Status |",
        "| --- | --- | --- | --- |",
    ]
    for row in data["requirements"]:
        title = f"{row['id']} {row['title']}".strip()
        lines.append(
            f"| {title} | {_join(row['tasks'])} | {_join(row['tests'])} | {LABELS[row['status']]} |"
        )
    lines += [
        "",
        "## Tests",
        "",
        "| Test | Requirements | Status | Planned sub-cases | Sub-cases with pass | Manifests |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in data["tests"]:
        manifests = _join(
            f"[{Path(m['file']).name}](../../{m['file']}) "
            f"({m['status']}{', superseded' if 'superseded_by' in m else ''})"
            for m in row["manifests"]
        )
        plan_note = "" if row["in_validation_plan"] else " (not in validation plan)"
        lines.append(
            f"| {row['id']}{plan_note} | {_join(row['requirements'])} | {LABELS[row['status']]} | "
            f"{_join(row['subcases'])} | {_join(row['subcases_with_pass'])} | {manifests} |"
        )
    lines += [
        "",
        "## Engineering tasks",
        "",
        "| Task | Gate | Tests | Manifests |",
        "| --- | --- | --- | --- |",
    ]
    for row in data["tasks"]:
        counts = _join(f"{k} {v}" for k, v in row["manifest_counts"].items())
        lines.append(f"| {row['id']} | {row['gate']} | {_join(row['tests'])} | {counts} |")
    return "\n".join(lines) + "\n"


def render_json(data: Json) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out_dir = args.out_dir if args.out_dir is not None else root / OUT_DIR
    try:
        data = build(root)
    except (TraceabilityError, OSError, json.JSONDecodeError) as error:
        print(f"build_traceability: {error}", file=sys.stderr)
        return 2
    outputs = {out_dir / OUT_MD: render_markdown(data), out_dir / OUT_JSON: render_json(data)}
    for path, text in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"build_traceability: wrote {path}")
    errors = {key: data["gaps"][key] for key in STRUCTURAL_GAPS if data["gaps"][key]}
    for key, values in errors.items():
        print(f"build_traceability: structural error {key}: {', '.join(values)}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
