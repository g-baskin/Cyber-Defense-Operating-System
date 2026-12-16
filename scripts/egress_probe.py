"""Egress probe run inside the app container (ENG-025B, S02b). Prints one JSON object.

Expected on the internal network: TCP to a public IP and public DNS resolution fail, while the
internal PostgreSQL service accepts TCP and an authenticated ``SELECT 1`` as the runtime role.
"""

from __future__ import annotations

import json
import os
import socket


def _tcp(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=3):
            return "connected"
    except OSError as error:
        return f"failed:{type(error).__name__}"


def _dns(name: str) -> str:
    try:
        socket.getaddrinfo(name, 443)
        return "resolved"
    except OSError as error:
        return f"failed:{type(error).__name__}"


def _sql() -> str:
    import psycopg

    url = os.environ.get("CDOS_RUNTIME_DATABASE_URL", "").replace(
        "postgresql+psycopg", "postgresql"
    )
    try:
        with psycopg.connect(url, connect_timeout=3) as connection:
            row = connection.execute("SELECT current_user = 'cdos_runtime', 1").fetchone()
        return "ok" if row == (True, 1) else "unexpected"
    except Exception as error:  # noqa: BLE001 - report the class only
        return f"failed:{type(error).__name__}"


if __name__ == "__main__":
    print(
        json.dumps(
            {
                "tcp_1.1.1.1:443": _tcp("1.1.1.1", 443),
                "tcp_8.8.8.8:53": _tcp("8.8.8.8", 53),
                "dns_example.com": _dns("example.com"),
                "dns_pypi.org": _dns("pypi.org"),
                "tcp_postgres:5432": _tcp("postgres", 5432),
                "sql_postgres_runtime_role": _sql(),
            },
            sort_keys=True,
        )
    )
