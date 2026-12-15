from __future__ import annotations

import json
import os
from urllib.parse import urlparse

import psycopg

EXPECTED_VERSION_NUMBER = 160016
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def database_url() -> str:
    value = os.environ.get("CDOS_DATABASE_ADMIN_URL", "")
    parsed = urlparse(value)
    if parsed.scheme not in {"postgresql", "postgres"}:
        raise RuntimeError("CDOS_DATABASE_ADMIN_URL must be a PostgreSQL URL")
    if parsed.hostname not in LOOPBACK_HOSTS:
        raise RuntimeError("P0.9 database preflight is restricted to a loopback host")
    if parsed.path != "/cdos":
        raise RuntimeError("P0.9 database preflight is restricted to the cdos database")
    return value


def main() -> None:
    with psycopg.connect(database_url()) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT current_setting('server_version_num')::integer, "
                "current_setting('server_version'), current_database(), current_user"
            )
            version_number, version, database, user = cursor.fetchone()

    if version_number != EXPECTED_VERSION_NUMBER:
        raise RuntimeError(
            f"expected PostgreSQL {EXPECTED_VERSION_NUMBER}, received {version_number}"
        )

    print(
        json.dumps(
            {
                "database": database,
                "expected_server_version_num": EXPECTED_VERSION_NUMBER,
                "server_version": version,
                "server_version_num": version_number,
                "bootstrap_user": user,
                "loopback_only": True,
                "status": "pass",
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
