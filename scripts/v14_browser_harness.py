"""V14 real-browser harness: serve web/dist with synthetic two-tenant workspace data.

Development only; binds 127.0.0.1. Default mode uses the in-memory principals and stubs from
tests/test_workspace_api.py. ``--database`` reuses the ENG-023a PostgreSQL world (real inventory,
evidence, job and audit services) against a disposable loopback test database, truncating the
same tables that integration test truncates. Synthetic credentials and IDs for the browser driver
go to ``--state-out`` (mode 0600, outside the repository).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tests" / "integration")]

import uvicorn  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from cdos.settings import Settings  # noqa: E402

LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _stub_app() -> tuple[FastAPI, dict[str, object]]:
    from test_workspace_api import EVIDENCE_B, JOB_A, KNOWLEDGE, NOW, RecordingAppender, provider

    from cdos.api.app import create_app
    from cdos.audit.service import AuditService

    app = create_app(
        Settings(web_dist_dir=ROOT / "web" / "dist"),
        identity_provider=provider(),
        audit_service=AuditService(RecordingAppender(), clock=lambda: NOW),
        clock=lambda: NOW,
        workspace=KNOWLEDGE,
    )
    tokens = {k: f"eng023a-{k}-development-token-0000000000" for k in ("a.analyst", "b.analyst")}
    return app, {"mode": "stub", "tokens": tokens, "job_a": str(JOB_A),
                 "evidence_b": str(EVIDENCE_B)}  # fmt: skip


def _database_app() -> tuple[FastAPI, dict[str, object]]:
    for name in ("CDOS_TEST_DATABASE_URL", "CDOS_AUDIT_DATABASE_URL", "CDOS_DATABASE_ADMIN_URL"):
        url = os.environ.get(name, "")
        if urlsplit(url).hostname not in LOOPBACK:
            raise SystemExit(f"{name} must be set to a loopback test database")
    import psycopg
    import test_cases_api_db as cases_db
    import test_workspace_api_db as db
    from harness import build_harness
    from harness.ai_fixture import snapshots
    from harness.clock import REFERENCE_CLOCK
    from sqlalchemy import create_engine
    from test_workspace_api import registry

    from cdos.ai_assurance.workspace import StaticAIAssuranceStore
    from cdos.audit.persistence import PostgresAuditAppender
    from cdos.audit.service import AuditService
    from cdos.cases.models import CaseDraft, Severity
    from cdos.cases.service import CaseService
    from cdos.detection import load_candidate_library
    from cdos.evidence.service import EvidenceService

    with psycopg.connect(os.environ["CDOS_DATABASE_ADMIN_URL"], autocommit=True) as connection:
        connection.execute(cases_db.TRUNCATE)
        connection.execute(f"TRUNCATE {db.TABLES}")
    runtime = create_engine(os.environ["CDOS_TEST_DATABASE_URL"], pool_size=4, max_overflow=0)
    audit = create_engine(os.environ["CDOS_AUDIT_DATABASE_URL"], pool_size=2, max_overflow=0)
    ids = build_harness(REFERENCE_CLOCK).identity
    cases = CaseService(
        runtime,
        validator=ids.provider,
        clock=ids.clock,
        use_cases=load_candidate_library(),
        registry=cases_db.agent_registry(),
    )
    case_evidence = EvidenceService(
        runtime,
        audit=AuditService(PostgresAuditAppender(audit), clock=ids.clock),
        validator=ids.provider,
        clock=ids.clock,
    )
    # Same synthetic agent registry as stub mode, so hostile untrusted text is on screen; the
    # AI assurance views read the synthetic F14 snapshots used by the API tests.
    db.KNOWLEDGE = replace(
        db.KNOWLEDGE,
        agents=registry(),
        ai_assurance=StaticAIAssuranceStore(snapshots()),
        cases=cases,
        case_evidence=case_evidence,
    )
    world = db.World(runtime, audit, ids)  # serves web/dist relative to the repository root
    for prefix in ("a", "b"):
        cases.open_case(
            ids.authenticate(f"{prefix}.admin"),
            CaseDraft(title=f"Synthetic review case {prefix.upper()}", severity=Severity.MEDIUM),
        )
    app = world.client.app
    if not isinstance(app, FastAPI):
        raise SystemExit("unexpected application type")
    state: dict[str, object] = {
        "mode": "database",
        "tokens": {k: ids.credential(k) for k in ("a.analyst", "b.analyst")},
        "job_a": str(world.job["a"]),
        "evidence_a": str(world.sealed["a"]),
        "evidence_b": str(world.sealed["b"]),
        "source_counts": {k: len(v) for k, v in world.source.items()},
    }
    return app, state


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--database", action="store_true")
    parser.add_argument("--state-out", type=Path, required=True)
    args = parser.parse_args()
    if args.state_out.resolve().is_relative_to(ROOT):
        raise SystemExit("--state-out must be outside the repository")
    app, state = _database_app() if args.database else _stub_app()
    args.state_out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.state_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(state, handle)
    uvicorn.run(app, host="127.0.0.1", port=args.port, server_header=False)


if __name__ == "__main__":
    main()
