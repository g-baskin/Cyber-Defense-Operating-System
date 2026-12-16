"""ENG-026 release/assurance tooling: SBOM, traceability and release manifest.

Trace: ENG-026, REG-08/REG-10/REG-11, S08a/S08c, S10a, S11. Synthetic inputs only.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import shutil
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "schemas" / "cyclonedx" / "1.6"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    return module


sbom = _load("build_sbom")
trace = _load("build_traceability")
register = _load("build_python_license_register")
release = _load("release_manifest")


# --------------------------------------------------------------------------- SBOM

SHA_A = "a" * 64
SHA_B = "b" * 64
UV_LOCK = f"""
version = 1
revision = 3
requires-python = ">=3.13"

[[package]]
name = "demo-project"
version = "0.1.0"
source = {{ editable = "." }}
dependencies = [{{ name = "runtime-lib", extra = ["fast"] }}]

[package.dev-dependencies]
dev = [{{ name = "dev_tool" }}]

[[package]]
name = "runtime-lib"
version = "1.2.3"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://f.invalid/runtime_lib-1.2.3.tar.gz", hash = "sha256:{SHA_A}" }}

[package.optional-dependencies]
fast = [{{ name = "speedup" }}]

[[package]]
name = "speedup"
version = "2.0.0"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [{{ url = "https://f.invalid/speedup-2.0.0-py3-none-any.whl", hash = "sha256:{SHA_B}" }}]

[[package]]
name = "dev_tool"
version = "0.9"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [{{ url = "https://f.invalid/dev_tool-0.9-py3-none-any.whl", hash = "sha256:{SHA_A}" }}]
"""
DIGEST = hashlib.sha512(b"synthetic").digest()
INTEGRITY = "sha512-" + base64.b64encode(DIGEST).decode()


def _npm_lock() -> dict[str, Any]:
    entry = {"resolved": "https://registry.example.invalid/x.tgz", "integrity": INTEGRITY}
    return {
        "name": "demo-web",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo-web", "version": "0.0.0"},
            "node_modules/plain": {**entry, "version": "1.0.0", "license": "MIT"},
            "node_modules/@scope/tool": {**entry, "version": "2.0.0", "dev": True},
            "node_modules/dual": {**entry, "version": "3.0.0", "license": "(MIT OR Apache-2.0)"},
        },
    }


@pytest.fixture
def sbom_root(tmp_path: Path) -> Path:
    (tmp_path / "web").mkdir()
    (tmp_path / "uv.lock").write_text(UV_LOCK)
    (tmp_path / "web" / "package-lock.json").write_text(json.dumps(_npm_lock()))
    target = tmp_path / "schemas" / "cyclonedx" / "1.6"
    target.mkdir(parents=True)
    shutil.copy(SCHEMA_DIR / "spdx.schema.json", target / "spdx.schema.json")
    return tmp_path


def _schema_validator() -> Draft7Validator:
    names = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
    schemas = {name: json.loads((SCHEMA_DIR / name).read_text()) for name in names}
    resources = []
    for name, schema in schemas.items():
        resources.append((name, Resource.from_contents(schema)))
        resources.append((schema["$id"], Resource.from_contents(schema)))
    registry: Registry[Any] = Registry().with_resources(resources)
    return Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry)


def _by_ref(bom: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {component["bom-ref"]: component for component in bom["components"]}


def _props(component: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in component["properties"]}


def test_sbom_from_synthetic_locks_is_schema_valid_and_faithful(sbom_root: Path) -> None:
    bom = sbom.build_sbom(sbom_root)
    assert list(_schema_validator().iter_errors(bom)) == []
    components = _by_ref(bom)
    assert set(components) == {
        "pypi:runtime-lib@1.2.3",
        "pypi:speedup@2.0.0",
        "pypi:dev-tool@0.9",
        "npm:plain@1.0.0",
        "npm:@scope/tool@2.0.0",
        "npm:dual@3.0.0",
    }
    # Runtime closure follows extras; the dev tool is excluded from the runtime scope.
    assert components["pypi:speedup@2.0.0"]["scope"] == "required"
    assert components["pypi:dev-tool@0.9"]["scope"] == "excluded"
    # Python licenses are never guessed.
    runtime = components["pypi:runtime-lib@1.2.3"]
    assert "licenses" not in runtime
    assert _props(runtime)["cdos:license"] == sbom.PY_LICENSE_UNKNOWN
    assert runtime["externalReferences"][0]["hashes"] == [{"alg": "SHA-256", "content": SHA_A}]
    # npm licenses come from the lock; missing ones are unknown.
    assert components["npm:plain@1.0.0"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert components["npm:dual@3.0.0"]["licenses"] == [{"expression": "(MIT OR Apache-2.0)"}]
    scoped = components["npm:@scope/tool@2.0.0"]
    assert "licenses" not in scoped
    assert _props(scoped)["cdos:license"] == sbom.NPM_LICENSE_UNKNOWN
    assert scoped["purl"] == "pkg:npm/%40scope/tool@2.0.0"
    assert scoped["scope"] == "excluded"
    assert scoped["hashes"] == [{"alg": "SHA-512", "content": DIGEST.hex()}]


def test_sbom_is_deterministic_and_check_detects_drift(sbom_root: Path) -> None:
    out = sbom_root / "sbom.json"
    assert sbom.render(sbom.build_sbom(sbom_root)) == sbom.render(sbom.build_sbom(sbom_root))
    assert "timestamp" not in sbom.render(sbom.build_sbom(sbom_root))
    assert sbom.main(["--root", str(sbom_root), "--out", str(out)]) == 0
    assert sbom.main(["--root", str(sbom_root), "--out", str(out), "--check"]) == 0
    lock = _npm_lock()
    lock["packages"]["node_modules/plain"]["version"] = "1.0.1"
    (sbom_root / "web" / "package-lock.json").write_text(json.dumps(lock))
    assert sbom.main(["--root", str(sbom_root), "--out", str(out), "--check"]) == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [("integrity", "md5-AAAA"), ("integrity", None), ("resolved", None)],
)
def test_sbom_rejects_unhashed_or_unsupported_npm_entries(
    sbom_root: Path, field: str, value: str | None
) -> None:
    lock = _npm_lock()
    entry = lock["packages"]["node_modules/plain"]
    if value is None:
        del entry[field]
    else:
        entry[field] = value
    (sbom_root / "web" / "package-lock.json").write_text(json.dumps(lock))
    with pytest.raises(sbom.SbomError):
        sbom.build_sbom(sbom_root)


def test_sbom_rejects_non_sha256_uv_hash(sbom_root: Path) -> None:
    (sbom_root / "uv.lock").write_text(UV_LOCK.replace(f"sha256:{SHA_B}", "md5:abc"))
    with pytest.raises(sbom.SbomError):
        sbom.build_sbom(sbom_root)


def test_committed_sbom_is_current_and_schema_valid() -> None:
    assert sbom.main(["--root", str(ROOT), "--check"]) == 0
    bom = json.loads((ROOT / "docs" / "assurance" / "sbom.cdx.json").read_text())
    assert list(_schema_validator().iter_errors(bom)) == []
    entries = sbom.python_license_register(ROOT / sbom.PY_LICENSE_REGISTER)
    for component in bom["components"]:
        if component["purl"].startswith("pkg:pypi/"):
            # A Python license appears only when the register declares it for that exact package.
            declared = [
                e
                for e in entries.values()
                if sbom._normalize_pypi(e["name"]) == component["name"]
                and e["version"] == component["version"]
            ]
            assert len(declared) == 1
            props = _props(component)
            if declared[0]["licenses"]:
                assert len(component["licenses"]) == len(declared[0]["licenses"])
                assert props["cdos:license-source"].startswith("distribution metadata (")
            else:
                assert "licenses" not in component
                assert props["cdos:license"] == sbom.PY_LICENSE_UNKNOWN


def _register(root: Path, **packages: tuple[str, list[str]]) -> None:
    path = root / sbom.PY_LICENSE_REGISTER
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        {"name": name.replace("_", "-"), "version": v, "licenses": lic, "source": "License"}
        for name, (v, lic) in packages.items()
    ]
    path.write_text(json.dumps({"packages": rows}))


def test_sbom_takes_python_licenses_only_from_a_matching_register_entry(sbom_root: Path) -> None:
    _register(sbom_root, runtime_lib=("1.2.3", ["MIT"]), speedup=("2.0.0", []))
    components = _by_ref(sbom.build_sbom(sbom_root))
    runtime = components["pypi:runtime-lib@1.2.3"]
    assert runtime["licenses"] == [{"license": {"id": "MIT"}}]
    assert _props(runtime)["cdos:license-source"] == "distribution metadata (License)"
    assert "cdos:license" not in _props(runtime)
    # Declared nothing, or absent from the register: still unknown, never guessed.
    for ref in ("pypi:speedup@2.0.0", "pypi:dev-tool@0.9"):
        assert "licenses" not in components[ref]
        assert _props(components[ref])["cdos:license"] == sbom.PY_LICENSE_UNKNOWN


def test_sbom_refuses_a_register_entry_for_another_version(sbom_root: Path) -> None:
    _register(sbom_root, runtime_lib=("9.9.9", ["MIT"]))
    with pytest.raises(sbom.SbomError, match="stale"):
        sbom.build_sbom(sbom_root)


class _Meta:
    def __init__(self, **fields: Any) -> None:
        self.fields = fields

    def get(self, key: str) -> Any:
        return self.fields.get(key.replace("-", "_"))

    def get_all(self, key: str) -> Any:
        return self.fields.get(key.replace("-", "_"))


@pytest.mark.parametrize(
    ("meta", "expected"),
    [
        (_Meta(License_Expression="MIT", License="BSD"), (["MIT"], "License-Expression")),
        (_Meta(License="BSD-3-Clause"), (["BSD-3-Clause"], "License")),
        (
            _Meta(License="UNKNOWN", Classifier=["License :: OSI Approved :: ISC License (ISCL)"]),
            (["ISC License (ISCL)"], "classifier"),
        ),
        (
            _Meta(License="Apache License\nVersion 2.0", Classifier=["License :: OSI Approved"]),
            ([], "unknown"),
        ),
        (_Meta(License="x" * 65), ([], "unknown")),
        (_Meta(), ([], "unknown")),
    ],
)
def test_register_license_precedence(meta: Any, expected: tuple[list[str], str]) -> None:
    assert register.declared_licenses(meta) == expected


def test_committed_python_license_register_matches_the_locked_environment() -> None:
    assert register.main(["--root", str(ROOT), "--check"]) == 0


# --------------------------------------------------------------------------- traceability

BACKLOG = """# Backlog

| ID | Gate | Task | Depends | Owner | Size | Tests |
| --- | --- | --- | --- | --- | --- | --- |
| ENG-001 | G1 | Task one | none | Owner | S | V01, S01a/b |
| ENG-002 | G2 | Task two | none | Owner | S | V02–V04 |
| ENG-003 | G3 | Task three, nothing recorded | none | Owner | S | V05 |

## 3. Traceability matrix: synthetic

| PRD requirement | Engineering owner packages | Acceptance test |
| --- | --- | --- |
| TEL-001 Passing | ENG-001 | V01 |
| TEL-002 Blocked only | ENG-002 | V02 |
| TEL-003 Mixed | ENG-002 | V03 |
| TEL-004 No manifest | ENG-002 | V04 |
| TEL-005 No test | ENG-003 | none |

## 4. Regulated design traceability

| REG requirement | P1 engineering packages | S-test group | Later |
| --- | --- | --- | --- |
| REG-01 identity | 001 | S01 | later |

## 5. Next
"""
PLAN = """# Plan

| ID | Requirement | Check |
| --- | --- | --- |
| V01 | TEL-001 | one |
| V02 | TEL-002 | two |
| V03 | TEL-003 | three |
| V04 | TEL-004 | four |
| V05 | TEL-005 | five |
| S01 | REG-01 identity | S01a forged principal; S01b scope |
"""


def _manifest(test_id: str, status: str, task: str = "ENG-001") -> dict[str, Any]:
    return {
        "test_id": test_id,
        "status": status,
        "requirement_ids": [],
        "engineering_task_ids": [task],
        "expected_outcome": "x",
        "actual_outcome": "x",
        "commit": "0" * 40,
        "executed_at": "2026-12-16T00:00:00Z",
    }


@pytest.fixture
def trace_root(tmp_path: Path) -> Path:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "ENGINEERING-BACKLOG.md").write_text(BACKLOG)
    (tmp_path / "docs" / "VALIDATION-PLAN.md").write_text(PLAN)
    manifests = tmp_path / "evidence" / "manifests"
    manifests.mkdir(parents=True)
    for name, data in {
        "V01-pass.json": _manifest("V01", "pass"),
        "V02-blocked.json": _manifest("V02", "blocked", "ENG-002"),
        "V03-pass.json": _manifest("V03", "pass", "ENG-002"),
        "V03-blocked.json": _manifest("V03", "blocked", "ENG-002"),
        "S01a-pass.json": _manifest("S01a", "pass"),
    }.items():
        (manifests / name).write_text(json.dumps(data))
    return tmp_path


def test_test_id_expansion() -> None:
    assert trace.test_ids("V00–V15") == [f"V{n:02d}" for n in range(16)]
    assert trace.test_ids("A02/A07") == ["A02", "A07"]
    assert trace.test_ids("S01a/e, S12d; REG-01") == ["S01", "S12"]
    assert trace.test_ids("A04-A06") == ["A04", "A05", "A06"]
    assert trace.test_ids("no tests here, SBOM, AI-002") == []


def test_statuses_and_gaps(trace_root: Path) -> None:
    data = trace.build(trace_root)
    requirements = {row["id"]: row["status"] for row in data["requirements"]}
    assert requirements == {
        "TEL-001": "pass_evidence",
        "TEL-002": "blocked",
        "TEL-003": "partial_pass_evidence",
        "TEL-004": "no_evidence",
        "TEL-005": "no_test",
        # S01b has no pass manifest, so S01 is only partial.
        "REG-01": "partial_pass_evidence",
    }
    gaps = data["gaps"]
    assert gaps["requirements_without_test"] == ["TEL-005"]
    assert gaps["tests_without_evidence"] == ["V04", "V05"]
    assert gaps["g1_g3_tasks_without_manifest"] == ["ENG-003"]
    assert gaps["failing_tests"] == []


def test_fail_dominates_and_all_subcases_needed(trace_root: Path) -> None:
    manifests = trace_root / "evidence" / "manifests"
    (manifests / "S01b-pass.json").write_text(json.dumps(_manifest("S01b", "pass")))
    (manifests / "V01-fail.json").write_text(json.dumps(_manifest("V01", "fail")))
    data = trace.build(trace_root)
    requirements = {row["id"]: row["status"] for row in data["requirements"]}
    assert requirements["REG-01"] == "pass_evidence"
    assert requirements["TEL-001"] == "fail"
    assert data["gaps"]["failing_tests"] == ["V01"]


def test_unknown_references_and_invalid_status_are_reported(trace_root: Path) -> None:
    manifests = trace_root / "evidence" / "manifests"
    (manifests / "V99.json").write_text(json.dumps(_manifest("V99", "pass", "ENG-999")))
    gaps = trace.build(trace_root)["gaps"]
    assert gaps["manifests_with_unknown_test"] == ["evidence/manifests/V99.json"]
    assert gaps["manifests_with_unknown_task"] == ["evidence/manifests/V99.json"]
    (manifests / "V01-odd.json").write_text(json.dumps(_manifest("V01", "verified")))
    with pytest.raises(trace.TraceabilityError):
        trace.build(trace_root)


def test_never_claims_verification(trace_root: Path) -> None:
    data = trace.build(trace_root)
    markdown = trace.render_markdown(data)
    assert "verified" not in "".join(trace.ORDER)
    stripped = markdown.replace("not independently verified", "").replace("is not verification", "")
    assert "verified" not in stripped.lower()


def test_traceability_is_deterministic_and_written_to_out_dir(trace_root: Path) -> None:
    assert trace.render_json(trace.build(trace_root)) == trace.render_json(trace.build(trace_root))
    out = trace_root / "out"
    assert trace.main(["--root", str(trace_root), "--out-dir", str(out)]) == 0
    first = (out / "traceability.json").read_text()
    assert trace.main(["--root", str(trace_root), "--out-dir", str(out)]) == 0
    assert (out / "traceability.json").read_text() == first
    assert (out / "TRACEABILITY.md").is_file()
    # A new manifest changes the output but is not an error: freshness is not enforced.
    manifests = trace_root / "evidence" / "manifests"
    (manifests / "V04-pass.json").write_text(json.dumps(_manifest("V04", "pass", "ENG-002")))
    assert trace.main(["--root", str(trace_root), "--out-dir", str(out)]) == 0
    assert (out / "traceability.json").read_text() != first
    # Missing evidence is a gap, never a structural error.
    assert trace.build(trace_root)["gaps"]["tests_without_evidence"] == ["V05"]


def test_structural_errors_fail_after_writing(trace_root: Path) -> None:
    manifests = trace_root / "evidence" / "manifests"
    (manifests / "V99.json").write_text(json.dumps(_manifest("V99", "pass", "ENG-999")))
    out = trace_root / "out"
    assert trace.main(["--root", str(trace_root), "--out-dir", str(out)]) == 1
    assert (out / "traceability.json").is_file()
    (manifests / "V01-odd.json").write_text(json.dumps(_manifest("V01", "verified")))
    assert trace.main(["--root", str(trace_root), "--out-dir", str(out)]) == 2


def test_repository_traceability_has_no_structural_errors(tmp_path: Path) -> None:
    assert trace.main(["--root", str(ROOT), "--out-dir", str(tmp_path)]) == 0
    assert not (ROOT / "docs" / "assurance" / "TRACEABILITY.md").exists()


# --------------------------------------------------------------------------- release manifest


@pytest.fixture
def release_root(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n')
    for relative in release.INPUTS:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"synthetic {relative}\n")
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "demo-0.1.0-py3-none-any.whl").write_bytes(b"wheel")
    (dist / "demo-0.1.0.tar.gz").write_bytes(b"sdist")
    (dist / ".gitignore").write_text("*")
    (tmp_path / "trace.json").write_text("{}")
    web = tmp_path / "web" / "dist"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("<!doctype html>")
    (web / "assets" / "app.js").write_text("export {};")
    return tmp_path


def _manifest_for(root: Path, scans: dict[str, Path] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = release.build_manifest(
        root, root / "dist", root / "web" / "dist", "c" * 40, scans or {}, root / "trace.json"
    )
    return result


def test_release_manifest_hashes_artifacts_and_records_unsigned_state(release_root: Path) -> None:
    manifest = _manifest_for(release_root)
    artifacts = {a["path"]: a for a in manifest["artifacts"]}
    assert set(artifacts) == {
        "demo-0.1.0-py3-none-any.whl",
        "demo-0.1.0.tar.gz",
        "index.html",
        "assets/app.js",
    }
    assert artifacts["demo-0.1.0.tar.gz"]["sha256"] == hashlib.sha256(b"sdist").hexdigest()
    assert artifacts["demo-0.1.0-py3-none-any.whl"]["kind"] == "wheel"
    assert manifest["commit"] == "c" * 40
    assert manifest["signing"]["status"] == "planned"
    assert {s["name"]: s["status"] for s in manifest["scans"]} == {
        "npm-audit": "not available",
        "pip-audit": "not available",
    }
    assert release.render(manifest) == release.render(_manifest_for(release_root))


def test_release_manifest_parses_scan_results(release_root: Path) -> None:
    pip_audit = release_root / "pip.json"
    pip_audit.write_text(json.dumps({"dependencies": [{"name": "x", "vulns": [{"id": "V-1"}]}]}))
    npm_audit = release_root / "npm.json"
    npm_audit.write_text(json.dumps({"metadata": {"vulnerabilities": {"total": 0}}}))
    scans = {
        s["name"]: s
        for s in _manifest_for(release_root, {"pip-audit": pip_audit, "npm-audit": npm_audit})[
            "scans"
        ]
    }
    assert (scans["pip-audit"]["status"], scans["pip-audit"]["vulnerabilities"]) == ("findings", 1)
    assert scans["npm-audit"]["status"] == "no known vulnerabilities"
    garbage = release_root / "garbage.json"
    garbage.write_text("not json")
    scans = {s["name"]: s for s in _manifest_for(release_root, {"pip-audit": garbage})["scans"]}
    assert scans["pip-audit"]["status"] == "unparsed"


def test_web_tree_digest_tracks_content(release_root: Path) -> None:
    before = _manifest_for(release_root)["web_dist_tree_sha256"]
    (release_root / "web" / "dist" / "assets" / "app.js").write_text("export const x = 1;")
    assert _manifest_for(release_root)["web_dist_tree_sha256"] != before


def test_release_manifest_refuses_incomplete_or_unsafe_inputs(release_root: Path) -> None:
    (release_root / "dist" / "demo-0.1.0.tar.gz").unlink()
    with pytest.raises(release.ManifestError):
        _manifest_for(release_root)
    (release_root / "dist" / "demo-0.1.0.tar.gz").write_bytes(b"sdist")
    (release_root / "web" / "dist" / "link.js").symlink_to(release_root / "pyproject.toml")
    with pytest.raises(release.ManifestError):
        _manifest_for(release_root)
    (release_root / "web" / "dist" / "link.js").unlink()
    (release_root / "uv.lock").unlink()
    with pytest.raises(release.ManifestError):
        _manifest_for(release_root)
    assert release.main(["--root", str(release_root), "--dist", str(release_root / "dist")]) == 2


# --------------------------------------------------------------------------- CI workflow


def test_assurance_ci_job_is_read_only_and_pinned() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    job = workflow.split("\n  assurance:\n", 1)[1]
    assert "contents: read" in job
    assert "write" not in job.split("steps:", 1)[0]
    for line in job.splitlines():
        if "uses:" in line:
            ref = line.split("@", 1)[1].split()[0]
            assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), line
    assert "secrets." not in workflow
    assert "pull_request_target" not in workflow
    # Whole workflow: read-only default token and every action pinned to a full commit SHA.
    assert "\npermissions:\n  contents: read\n" in workflow
    for line in workflow.splitlines():
        if "uses:" in line:
            ref = line.split("@", 1)[1].split()[0]
            assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), line
        assert ": write" not in line, line
    for check in (
        "build_sbom.py --check",
        "build_traceability.py --out-dir",
        "release_manifest.py",
    ):
        assert check in job
    assert "build_traceability.py --check" not in job
    assert "build_python_license_register.py --check" in job


def test_security_scan_job_is_read_only_and_gates_on_repository_findings() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    job = workflow.split("\n  security-scans:\n", 1)[1]
    head = job.split("steps:", 1)[0]
    assert "contents: read" in head and "pull-requests: read" in head and "write" not in head
    assert "gitleaks/gitleaks-action@" in job and "fetch-depth: 0" in job
    fs_scan = job.split("scan-type: fs", 1)[1].split("- name:", 1)[0]
    assert 'exit-code: "1"' in fs_scan and "severity: HIGH,CRITICAL" in fs_scan
    assert "scanners: vuln,misconfig" in fs_scan
    image_scan = job.split("scan-type: image", 1)[1].split("- name:", 1)[0]
    assert 'exit-code: "0"' in image_scan  # report only; see VULNERABILITY-TRIAGE.md
    # Each ignore is an exact fingerprint (file:rule:line, optionally prefixed by a commit).
    ignores = (ROOT / ".gitleaksignore").read_text().splitlines()
    pins = [line for line in ignores if line and not line.startswith("#")]
    assert pins and all(len(line.split(":")) in (3, 4) for line in pins)
