"""V14 real-browser harness: serve web/dist with synthetic two-tenant workspace data.

Development only; binds 127.0.0.1. Default mode uses the in-memory principals and stubs from
tests/test_workspace_api.py. ``--database`` reuses the ENG-023a PostgreSQL world (real inventory,
evidence, job and audit services) against a disposable loopback test database, truncating the
same tables that integration test truncates. Synthetic credentials and IDs for the browser driver
go to ``--state-out`` (mode 0600, outside the repository). With ``--token-file`` the tenant A
analyst (``a.analyst``) keeps one development credential across runs: it is generated once per
installation, stored only in that file (mode 0600, outside the repository) and never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import stat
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
STABLE_PRINCIPAL = "a.analyst"
TOKEN_PATTERN = re.compile(r"cdos-dev-[A-Za-z0-9_-]{43}")


def load_or_create_token(path: Path) -> str:
    """Return the stored development credential, creating it on first use. Never prints it."""
    path = path.expanduser()
    if path.resolve().is_relative_to(ROOT):
        raise SystemExit("--token-file must be outside the repository")
    if not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        token = "cdos-dev-" + secrets.token_urlsafe(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(token + "\n")
        return token
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        raise SystemExit("--token-file must be a regular file owned by the current user")
    if info.st_mode & 0o077:
        raise SystemExit("--token-file must not be readable by group or others (chmod 600)")
    token = path.read_text(encoding="utf-8").strip()
    if not TOKEN_PATTERN.fullmatch(token):
        raise SystemExit("--token-file does not hold a CDOS development credential")
    return token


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


def _seal_health(world: object) -> None:
    """Seal synthetic ENG-014 health assessments for every harness source (ENG-023g).

    Tenant A's first source is a complete query and its second a partial one, so the workspace
    shows partial telemetry; tenant B gets one complete assessment for cross-tenant checks.
    """
    from findings_support import assess, f05_records
    from health_support import PROFILE_ID, PROFILE_REVISION

    from cdos.connectors.results import QueryState
    from cdos.health import seal_assessment

    ids, inventory, evidence = world.ids, world.inventory, world.evidence  # type: ignore[attr-defined]
    for prefix, source_ids in sorted(world.source.items()):  # type: ignore[attr-defined]
        admin = ids.authenticate(f"{prefix}.admin")
        for index, source_id in enumerate(source_ids):
            # The health fixture records belong to the harness health profile, so the assessed
            # copy is pinned to it; the source ID stays the inventory's.
            record = inventory.get(admin, source_id).model_copy(
                update={"profile_id": PROFILE_ID, "profile_revision": PROFILE_REVISION}
            )
            state = QueryState.COMPLETE if index == 0 else QueryState.PARTIAL
            seal_assessment(
                evidence,
                admin,
                assess(record, state, f05_records()),
                job_id=world.job[prefix],  # type: ignore[attr-defined]
            )


def _database_app(stable_token: str | None = None) -> tuple[FastAPI, dict[str, object]]:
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
    from harness.identities import generate_credential
    from sqlalchemy import create_engine
    from test_workspace_api import registry

    from cdos.ai_assurance.workspace import StaticAIAssuranceStore
    from cdos.audit.persistence import PostgresAuditAppender
    from cdos.audit.service import AuditService
    from cdos.cases.models import CaseDraft, Severity
    from cdos.cases.service import CaseService
    from cdos.detection import load_candidate_library
    from cdos.evidence.service import EvidenceService
    from cdos.health.reader import PostgresHealthReader

    with psycopg.connect(os.environ["CDOS_DATABASE_ADMIN_URL"], autocommit=True) as connection:
        connection.execute(cases_db.TRUNCATE)
        connection.execute(f"TRUNCATE {db.TABLES}")
    runtime = create_engine(os.environ["CDOS_TEST_DATABASE_URL"], pool_size=4, max_overflow=0)
    audit = create_engine(os.environ["CDOS_AUDIT_DATABASE_URL"], pool_size=2, max_overflow=0)

    def credential(key: str) -> str:
        if stable_token and key == STABLE_PRINCIPAL:
            return stable_token
        return generate_credential(key)

    ids = build_harness(REFERENCE_CLOCK, credential_factory=credential).identity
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
        health=PostgresHealthReader(runtime),
    )
    world = db.World(runtime, audit, ids)  # serves web/dist relative to the repository root
    _seal_health(world)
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
    parser.add_argument("--token-file", type=Path, default=None)
    args = parser.parse_args()
    if args.state_out.resolve().is_relative_to(ROOT):
        raise SystemExit("--state-out must be outside the repository")
    if args.token_file is not None and not args.database:
        raise SystemExit("--token-file applies to --database mode only")
    stable = load_or_create_token(args.token_file) if args.token_file is not None else None
    app, state = _database_app(stable) if args.database else _stub_app()
    args.state_out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.state_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(state, handle)
    uvicorn.run(app, host="127.0.0.1", port=args.port, server_header=False)


if __name__ == "__main__":
    main()
