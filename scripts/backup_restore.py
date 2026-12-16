"""Local synthetic backup/restore/verify through the PostgreSQL container (ENG-025).

Usage (URLs and container ID from the environment, never from files in the repository)::

    CDOS_POSTGRES_CONTAINER=<docker id> CDOS_DATABASE_ADMIN_URL=... \\
      uv run --frozen python scripts/backup_restore.py backup --out build/backup
    uv run --frozen python scripts/backup_restore.py restore --manifest <dir>/<x>.manifest.json
    uv run --frozen python scripts/backup_restore.py verify --manifest <dir>/<x>.manifest.json

See docs/RUNBOOK.md. Synthetic evaluation data only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from cdos.ops.backup import (
    BackupError,
    Target,
    backup,
    load_manifest,
    repository_head,
    restore,
    verify,
)

ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("backup", "restore", "verify"))
    parser.add_argument("--out", type=Path, default=Path("build/backup"))
    parser.add_argument("--manifest", type=Path)
    parser.add_argument(
        "--superuser", default=os.environ.get("CDOS_POSTGRES_SUPERUSER", "postgres")
    )
    args = parser.parse_args()
    admin_url = os.environ.get("CDOS_DATABASE_ADMIN_URL", "")
    if urlparse(admin_url).hostname not in LOOPBACK:
        print("CDOS_DATABASE_ADMIN_URL must point at a loopback host", file=sys.stderr)
        return 2
    try:
        target = Target(os.environ.get("CDOS_POSTGRES_CONTAINER", ""), args.superuser)
        if args.command == "backup":
            print(backup(target, admin_url, args.out))
            return 0
        if args.manifest is None:
            print("--manifest is required", file=sys.stderr)
            return 2
        manifest = (
            restore(target, admin_url, args.manifest)
            if args.command == "restore"
            else load_manifest(args.manifest)
        )
        if args.command == "verify":
            print(json.dumps(verify(admin_url, manifest, repository_head(ROOT)), sort_keys=True))
        return 0
    except BackupError as error:
        print(f"{args.command} failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
