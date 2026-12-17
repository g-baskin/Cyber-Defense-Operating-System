"""S03b leak scan beyond fixtures/: reports, job records, audit rows, error bodies and logs.

Runs the ENG-016 two-tenant demo on the pinned PostgreSQL schema, sends synthetic secret
sentinels at the API boundary, then scans every written artifact, every persisted row, every
error body and every captured log line. Synthetic only; passing is scoped evidence.
Trace: S03b, S12a, REG-03, REG-12, TM-07; ENG-009, ENG-016.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from harness.scanner import Finding, scan_text, scan_tree
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.api.app import create_app
from cdos.api.routes import packaged_knowledge
from cdos.jobs.models import JobContractError, parse_job_submission
from cdos.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TABLES = (
    "finding_status_event",
    "finding",
    "evidence_record",
    "job_run",
    "source_owner_history",
    "source_instance",
    "source_owner",
    "approval_consumption",
    "approval_decision",
    "approval_request",
    "audit_event",
)
# Synthetic sentinels shaped like secrets; each must be caught by the scanner if it leaks.
SENTINELS = {
    "bearer": "cdos-dev-S03bSentinelBearerToken0000000001",
    "assignment": "password=S03bSentinelValue0000000002",
    "url": "postgresql://s03b:S03bSentinelPass0000003@db.invalid/cdos",
    "forge": "ghp_S03bSentinel000000000000000000000000004",
}
SECRET_KINDS = frozenset(
    {
        "private_key",
        "cloud_access_key",
        "forge_token",
        "chat_token",
        "jwt",
        "url_credentials",
        "harness_credential",
        "secret_assignment",
    }
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def _load_demo() -> Any:
    name = "cdos_eng016_demo_vertical_slice"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts/demo_vertical_slice.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


demo = _load_demo()


def truncate() -> None:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(f"TRUNCATE {', '.join(TABLES)}")


def dump_rows() -> dict[str, str]:
    assert ADMIN_URL is not None
    out: dict[str, str] = {}
    with psycopg.connect(ADMIN_URL) as connection:
        for table in TABLES:
            rows = connection.execute(
                f"SELECT row_to_json(t)::text FROM {table} t"  # noqa: S608 - fixed table names
            ).fetchall()
            out[table] = "\n".join(str(r[0]) for r in rows)
    return out


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL and AUDIT_URL
    truncate()
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()
    truncate()


class ExplodingJobs:
    """Job store whose every call fails with a secret-shaped message (server-side fault)."""

    def __getattr__(self, name: str) -> Any:
        def fail(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError(f"synthetic store fault {SENTINELS['url']}")

        return fail


def secret_findings(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.kind in SECRET_KINDS]


def test_scanner_catches_every_sentinel() -> None:
    for name, value in SENTINELS.items():
        assert secret_findings(scan_text(value)), name


def test_demo_outputs_rows_errors_and_logs_hold_no_secret(
    engines: tuple[Engine, Engine],
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    run = demo.VerticalSlice(*engines).run()
    world = run.slice
    output = tmp_path / "demo"
    demo.write_outputs(run, run.summary(), output)
    print(demo.render(run.summary()))  # the operator-visible console report

    client = TestClient(
        create_app(
            Settings(),
            identity_provider=world.ids.provider,
            audit_service=world.audit,
            clock=world.clock,
            workspace=replace(
                packaged_knowledge(),
                inventory=world.inventory,
                evidence=world.evidence,
                jobs=world.jobs,
            ),
        ),
        raise_server_exceptions=False,
    )
    valid = world.ids.credential("a.analyst")
    job_id = world.sources["A"][0].job.job_id
    bodies: list[str] = []
    probes: list[tuple[str, str, dict[str, str]]] = [
        ("GET", "/api/v1/sources", {"Authorization": f"Bearer {SENTINELS['bearer']}"}),
        ("GET", "/api/v1/sources", {"Authorization": SENTINELS["assignment"]}),
        ("GET", f"/api/v1/jobs/{job_id}", {"Authorization": f"Bearer {SENTINELS['forge']}"}),
        (
            "GET",
            f"/api/v1/sources?cursor={SENTINELS['forge']}",
            {"Authorization": f"Bearer {valid}"},
        ),
        (
            "GET",
            f"/api/v1/jobs/{SENTINELS['assignment']}",
            {"Authorization": f"Bearer {valid}"},
        ),
        (
            "GET",
            f"/api/v1/evidence/{uuid4()}",
            {"Authorization": f"Bearer {valid}", "X-Request-ID": SENTINELS["url"]},
        ),
    ]
    for method, path, headers in probes:
        response = client.request(method, path, headers=headers)
        assert response.status_code >= 400, path
        bodies.append(f"{response.status_code} {dict(response.headers)} {response.text}")

    # An unhandled server fault whose message carries a secret is logged and answered generically.
    faulty = TestClient(
        create_app(
            Settings(),
            identity_provider=world.ids.provider,
            audit_service=world.audit,
            clock=world.clock,
            workspace=replace(packaged_knowledge(), jobs=ExplodingJobs()),
        ),
        raise_server_exceptions=False,
    )
    response = faulty.get(f"/api/v1/jobs/{uuid4()}", headers={"Authorization": f"Bearer {valid}"})
    assert response.status_code == 500
    bodies.append(f"{response.status_code} {dict(response.headers)} {response.text}")

    # A job carrying a credential is refused before it can be persisted (S03a, S03b).
    for value in SENTINELS.values():
        with pytest.raises(JobContractError) as error:
            parse_job_submission(
                {
                    "job_type": "synthetic_noop",
                    "idempotency_key": "s03b-sentinel-0001",
                    "parameters": {"kind": "synthetic_noop", "command": value},
                }
            )
        bodies.append(str(error.value))

    captured = capfd.readouterr()
    logs = "\n".join(
        f"{r.levelname} {r.name} {r.getMessage()} {r.exc_text or ''}"
        for r in caplog.records
        # httpx is the test's own client echoing the URL it sent; only server logs are in scope.
        if not r.name.startswith("httpx")
    )
    surfaces: dict[str, str] = {
        "error_bodies": "\n".join(bodies),
        "logs": logs,
        "stdout": captured.out,
        "stderr": captured.err,
        **{f"db:{table}": text for table, text in dump_rows().items()},
    }
    report_findings, scanned = scan_tree(output)
    assert scanned >= 5
    leaks = secret_findings(report_findings)
    for name, text in surfaces.items():
        leaks += secret_findings(scan_text(text, name))
    assert leaks == [], [(f.path, f.line, f.kind) for f in leaks]

    # Exact values: neither the sentinels nor any generated credential appears anywhere.
    everything = "\n".join(
        [*surfaces.values(), *(p.read_text() for p in output.rglob("*") if p.is_file())]
    )
    credentials = [world.ids.credential(k) for k in ("a.admin", "a.analyst", "b.admin")]
    for value in [*SENTINELS.values(), *credentials]:
        assert value not in everything
    # Every surface was actually populated, so an empty scan cannot pass vacuously.
    assert surfaces["db:audit_event"] and surfaces["db:job_run"] and surfaces["stdout"]
    assert any(r.name.startswith("cdos") for r in caplog.records), "no CDOS log records"


def test_reports_and_rows_hold_only_documentation_addresses(
    engines: tuple[Engine, Engine], tmp_path: Path
) -> None:
    run = demo.VerticalSlice(*engines).run()
    output = tmp_path / "demo"
    demo.write_outputs(run, run.summary(), output)
    # Generated outputs are full of dotted record and field names, so the domain heuristic is not
    # applied here (S12a covers fixtures); addresses must all be documentation ranges.
    findings, _ = scan_tree(output)
    rows = dump_rows()
    for table, text in rows.items():
        findings += scan_text(text, f"db:{table}")
    # Non-vacuous: the persisted evidence really carries (documentation-range) addresses.
    assert any(net in "".join(rows.values()) for net in ("192.0.2.", "198.51.100.", "203.0.113."))
    addresses = [f for f in findings if f.kind.startswith("non_documentation_ip")]
    assert addresses == [], sorted({(f.path, f.kind, f.value) for f in addresses})[:20]
