"""ENG-025 integration: backup, teardown, restore into a fresh database, verify.

Trace: S09c (backup/restore synthetic scope and isolation), V15 (teardown), S02c (tenant
isolation after restore), S04 (audit digests). Destructive: drops and recreates the ``cdos``
database, so it runs only with ``CDOS_DESTRUCTIVE_RESTORE_TEST=1``, a loopback admin URL and
an explicit ``CDOS_POSTGRES_CONTAINER``. Synthetic data only.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlparse
from uuid import UUID

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from test_retention_db import TA, TB, Ids, seed, service

from cdos.evidence.models import Classification
from cdos.ops.backup import (
    BackupError,
    Target,
    backup,
    database_exists,
    drop_database,
    load_manifest,
    repository_head,
    restore,
    verify,
)
from cdos.persistence.database import tenant_transaction
from cdos.retention.models import RecordClass, RetentionPolicyDraft

ROOT = Path(__file__).resolve().parents[2]
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL", "")
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL", "")
CONTAINER = os.environ.get("CDOS_POSTGRES_CONTAINER", "")
ENABLED = (
    os.environ.get("CDOS_DESTRUCTIVE_RESTORE_TEST") == "1"
    and bool(CONTAINER and RUNTIME_URL)
    and urlparse(ADMIN_URL).hostname in {"127.0.0.1", "localhost", "::1"}
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not ENABLED, reason="destructive restore test is not enabled"),
]


def test_backup_teardown_restore_and_verify(tmp_path: Path) -> None:
    import psycopg

    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(
            "TRUNCATE disposition_tombstone, legal_hold_event, legal_hold, "
            "retention_policy_approval, retention_policy, evidence_record, audit_event"
        )
    runtime = create_engine(RUNTIME_URL, hide_parameters=True)
    ids = Ids()
    first, _ = seed(), seed(classification=Classification.CONFIDENTIAL)
    service(runtime, ids).propose_policy(
        ids("custodian"),
        RetentionPolicyDraft(
            tenant_id=TA, record_class=RecordClass.FINDINGS_REPORT, retention_days=30
        ),
    )
    runtime.dispose()

    target = Target(CONTAINER)
    head = repository_head(ROOT)
    late: list[UUID] = []
    # A write committed after the snapshot's counts but before pg_dump starts must be in
    # neither the counts nor the archive (one exported snapshot).
    manifest_path = backup(
        target,
        ADMIN_URL,
        tmp_path / "backup",
        after_snapshot=lambda: late.append(seed().evidence_id),
    )
    assert len(late) == 1
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    dump = manifest_path.parent / manifest["dump_file"]
    assert manifest["migration_head"] == head and manifest["format"] == "pg_dump-custom"
    assert manifest["evidence_record_rows"] == 2 and manifest["audit_event_rows"] >= 2
    assert len(manifest["sha256"]) == 64 and manifest["bytes"] == dump.stat().st_size
    assert dump.stat().st_mode & 0o077 == 0
    assert "postgresql://" not in manifest_path.read_text(encoding="utf-8")

    # Restore refuses an existing database and a tampered archive.
    with pytest.raises(BackupError, match="fresh database"):
        restore(target, ADMIN_URL, manifest_path)
    tampered = tmp_path / "tampered"
    tampered.mkdir()
    (tampered / manifest_path.name).write_bytes(manifest_path.read_bytes())
    data = bytearray(dump.read_bytes())
    data[len(data) // 2] ^= 0xFF
    (tampered / dump.name).write_bytes(bytes(data))
    with pytest.raises(BackupError, match="checksum"):
        load_manifest(tampered / manifest_path.name)

    # Teardown, then restore into a fresh database and verify.
    drop_database(target)
    assert not database_exists(ADMIN_URL, "cdos")
    restored = restore(target, ADMIN_URL, manifest_path)
    report = verify(ADMIN_URL, restored, head)
    assert report["audit_digests_verified"] and report["evidence_seals_verified"]
    assert report["evidence_record_rows"] == 2

    # Roles, grants and forced RLS survive the restore.
    runtime = create_engine(RUNTIME_URL, hide_parameters=True)
    try:
        with tenant_transaction(runtime, TA) as connection:
            ids_a = set(connection.scalars(text("SELECT evidence_id FROM evidence_record")))
        with tenant_transaction(runtime, TB) as connection:
            assert connection.scalar(text("SELECT count(*) FROM evidence_record")) == 0
        assert first.evidence_id in ids_a and len(ids_a) == 2
        assert late[0] not in ids_a
        with pytest.raises(DBAPIError):
            with tenant_transaction(runtime, TA) as connection:
                connection.execute(text("SELECT * FROM audit_event"))
    finally:
        runtime.dispose()
