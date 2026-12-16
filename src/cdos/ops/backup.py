"""Local synthetic backup, restore and verification through the PostgreSQL container (ENG-025).

Backup runs ``pg_dump --format=custom --create`` inside the pinned container and writes the
archive plus a manifest (SHA-256, size, migration head, row counts, server version). Restore
refuses a checksum mismatch or an existing target database, then recreates the database with
``pg_restore --create --exit-on-error``. Verification checks the migration head against the
manifest and the repository, recomputes every audit record digest and every evidence seal, and
compares row counts. There is no audit hash chain in P1: each audit row carries its own digest.

Evaluation tooling for synthetic data only: no encryption at rest, off-host copy, retention or
scheduling is provided, and this is not a disaster-recovery capability.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess  # noqa: S404 - fixed argument vectors, no shell
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import psycopg
from psycopg.rows import dict_row

from cdos.audit.service import AuditRecord
from cdos.evidence.models import SealedEvidence, verify_integrity

MANIFEST_VERSION = "cdos-backup-1"
_CONTAINER = re.compile(r"^[0-9a-f]{12,64}$")
_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_TIMEOUT_S = 600
_SNAPSHOT = re.compile(r"^[0-9A-F]+-[0-9A-F]+-[0-9]+$")
_CHUNK = 1 << 20


class BackupError(Exception):
    """Fixed, non-reflective failure; tool output and credentials are never included."""


@dataclass(frozen=True)
class Target:
    container_id: str
    superuser: str = "postgres"
    database: str = "cdos"

    def __post_init__(self) -> None:
        if not _CONTAINER.fullmatch(self.container_id):
            raise BackupError("container ID must be a hexadecimal Docker ID")
        if not (_IDENT.fullmatch(self.superuser) and _IDENT.fullmatch(self.database)):
            raise BackupError("invalid role or database name")


def _docker() -> str:
    path = shutil.which("docker")
    if path is None:
        raise BackupError("docker CLI is not available")
    return path


def _run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
    try:
        result = subprocess.run(  # noqa: S603 - validated, fixed argument vector
            [_docker(), *args], capture_output="stdout" not in kwargs and "stdin" not in kwargs,
            timeout=_TIMEOUT_S, check=False, **kwargs,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        raise BackupError("container command failed") from None
    if result.returncode != 0:
        raise BackupError("container command failed")
    return result


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def repository_head(root: Path) -> str:
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config()
    config.set_main_option("script_location", str(root / "migrations"))
    head = ScriptDirectory.from_config(config).get_current_head()
    if head is None:
        raise BackupError("repository has no migration head")
    return head


def _snapshot(admin_url: str) -> dict[str, Any]:
    with psycopg.connect(admin_url, row_factory=dict_row) as connection:
        return _read_counts(connection)


def _read_counts(connection: psycopg.Connection[dict[str, Any]]) -> dict[str, Any]:
    head = connection.execute("SELECT version_num FROM alembic_version").fetchone()
    audit = connection.execute("SELECT count(*) AS n FROM audit_event").fetchone()
    evidence = connection.execute("SELECT count(*) AS n FROM evidence_record").fetchone()
    version = connection.execute("SHOW server_version_num").fetchone()
    if not (head and audit and evidence and version):
        raise BackupError("database snapshot unavailable")
    return {
        "migration_head": head["version_num"],
        "audit_event_rows": int(audit["n"]),
        "evidence_record_rows": int(evidence["n"]),
        "server_version_num": int(version["server_version_num"]),
    }


def backup(
    target: Target,
    admin_url: str,
    out_dir: Path,
    *,
    after_snapshot: Callable[[], None] | None = None,
) -> Path:
    """Write ``<database>-<UTC>.dump`` and its manifest; return the manifest path.

    The manifest counts and the dump come from one snapshot: a REPEATABLE READ transaction
    exports its snapshot, reads the counts, and stays open while ``pg_dump --snapshot`` runs,
    so writes committed meanwhile are in neither. ``after_snapshot`` is a test hook that runs
    after the counts are read and before the dump starts.
    """
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    dump = out_dir / f"{target.database}-{stamp}.dump"
    with psycopg.connect(admin_url, row_factory=dict_row) as connection:
        connection.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        connection.read_only = True
        with connection.transaction():
            exported = connection.execute("SELECT pg_export_snapshot() AS id").fetchone()
            if not exported or not _SNAPSHOT.fullmatch(str(exported["id"])):
                raise BackupError("database snapshot unavailable")
            before = _read_counts(connection)
            if after_snapshot is not None:
                after_snapshot()
            with dump.open("wb") as handle:
                _run(
                    ["exec", target.container_id, "pg_dump", "-U", target.superuser,
                     "--format=custom", "--create", f"--snapshot={exported['id']}",
                     "--dbname", target.database],
                    stdout=handle, stderr=subprocess.DEVNULL,
                )  # fmt: skip
    dump.chmod(0o600)
    manifest = {
        "manifest_version": MANIFEST_VERSION,
        "format": "pg_dump-custom",
        "database": target.database,
        "dump_file": dump.name,
        "sha256": sha256_file(dump),
        "bytes": dump.stat().st_size,
        "created_at": datetime.now(UTC).isoformat(),
        **before,
    }
    path = out_dir / f"{dump.stem}.manifest.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def load_manifest(path: Path) -> dict[str, Any]:
    manifest: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("manifest_version") != MANIFEST_VERSION:
        raise BackupError("unsupported manifest")
    dump = path.parent / str(manifest["dump_file"])
    if dump.name != manifest["dump_file"] or not dump.is_file():
        raise BackupError("dump file missing")
    if sha256_file(dump) != manifest["sha256"] or dump.stat().st_size != manifest["bytes"]:
        raise BackupError("dump checksum mismatch")
    return manifest


def maintenance_url(admin_url: str) -> str:
    """Same server and credentials, ``postgres`` maintenance database."""
    return urlunparse(urlparse(admin_url)._replace(path="/postgres"))


def database_exists(admin_url: str, database: str) -> bool:
    with psycopg.connect(maintenance_url(admin_url)) as connection:
        row = connection.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (database,)
        ).fetchone()
    return row is not None


def drop_database(target: Target) -> None:
    """Teardown for the synthetic restore test: drop the database, forcing disconnects."""
    _run(["exec", target.container_id, "dropdb", "-U", target.superuser, "--force",
          target.database])  # fmt: skip


def restore(target: Target, admin_url: str, manifest_path: Path) -> dict[str, Any]:
    """Restore into a database that must not exist; checksum is verified first."""
    manifest = load_manifest(manifest_path)
    if manifest["database"] != target.database:
        raise BackupError("manifest database does not match the target")
    if database_exists(admin_url, target.database):
        raise BackupError("target database exists; restore only into a fresh database")
    with (manifest_path.parent / manifest["dump_file"]).open("rb") as handle:
        _run(
            ["exec", "-i", target.container_id, "pg_restore", "-U", target.superuser,
             "--create", "--exit-on-error", "--dbname", "postgres"],
            stdin=handle, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
    return manifest


def verify(admin_url: str, manifest: dict[str, Any], expected_head: str) -> dict[str, Any]:
    """Head, per-row audit digests, evidence seals and counts; raises on any mismatch."""
    report = _snapshot(admin_url)
    if report["migration_head"] != manifest["migration_head"] or (
        report["migration_head"] != expected_head
    ):
        raise BackupError("migration head mismatch")
    for key in ("audit_event_rows", "evidence_record_rows"):
        if report[key] != manifest[key]:
            raise BackupError("row count mismatch")
    fields = tuple(AuditRecord.model_fields)
    with psycopg.connect(admin_url, row_factory=dict_row) as connection:
        for row in connection.execute("SELECT * FROM audit_event"):
            record = AuditRecord.model_validate({key: row[key] for key in fields})
            if record.digest() != row["record_digest"]:
                raise BackupError("audit record digest mismatch")
        for row in connection.execute("SELECT * FROM evidence_record"):
            values = {key: row[key] for key in SealedEvidence.model_fields}
            if not verify_integrity(SealedEvidence.model_validate(values)):
                raise BackupError("evidence seal mismatch")
    return report | {"audit_digests_verified": True, "evidence_seals_verified": True}
