from __future__ import annotations

import os
from urllib.parse import urlparse

import psycopg
from psycopg import sql

LOGIN_ROLE_PASSWORD_ENV = {
    "cdos_migrator": "CDOS_MIGRATOR_PASSWORD",
    "cdos_runtime": "CDOS_RUNTIME_PASSWORD",
    "cdos_audit_append": "CDOS_AUDIT_APPEND_PASSWORD",
}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def required_secret(name: str) -> str:
    value = os.environ.get(name, "")
    if len(value) < 24:
        raise RuntimeError(f"{name} must contain at least 24 characters")
    return value


def admin_url() -> str:
    value = os.environ.get("CDOS_DATABASE_ADMIN_URL", "")
    parsed = urlparse(value)
    if parsed.scheme not in {"postgresql", "postgres"}:
        raise RuntimeError("CDOS_DATABASE_ADMIN_URL must be a PostgreSQL URL")
    if parsed.hostname not in LOOPBACK_HOSTS:
        raise RuntimeError("P1 database provisioning is restricted to a loopback host")
    if parsed.path != "/cdos":
        raise RuntimeError("P1 database provisioning is restricted to the cdos database")
    return value


def create_or_harden_login_role(
    cursor: psycopg.Cursor[tuple[object, ...]], role: str, password: str
) -> None:
    cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
    action = "CREATE" if cursor.fetchone() is None else "ALTER"
    cursor.execute(
        sql.SQL(
            f"{action} ROLE {{}} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB "
            "NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}"
        ).format(sql.Identifier(role), sql.Literal(password))
    )


def provision() -> None:
    passwords = {role: required_secret(name) for role, name in LOGIN_ROLE_PASSWORD_ENV.items()}
    if len(set(passwords.values())) != len(passwords):
        raise RuntimeError("database role passwords must be distinct")

    with psycopg.connect(admin_url(), autocommit=True) as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = 'cdos_schema_owner'")
            if cursor.fetchone() is None:
                cursor.execute(
                    "CREATE ROLE cdos_schema_owner NOLOGIN NOINHERIT NOSUPERUSER "
                    "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                )
            else:
                cursor.execute(
                    "ALTER ROLE cdos_schema_owner NOLOGIN NOINHERIT NOSUPERUSER "
                    "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                )

            for role, password in passwords.items():
                create_or_harden_login_role(cursor, role, password)

            cursor.execute("GRANT cdos_schema_owner TO cdos_migrator")
            cursor.execute("ALTER SCHEMA public OWNER TO cdos_schema_owner")
            cursor.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            cursor.execute("REVOKE CONNECT ON DATABASE cdos FROM PUBLIC")
            cursor.execute(
                "GRANT CONNECT ON DATABASE cdos TO "
                "cdos_migrator, cdos_runtime, cdos_audit_append"
            )
            cursor.execute("GRANT USAGE ON SCHEMA public TO cdos_runtime, cdos_audit_append")
            cursor.execute("ALTER ROLE cdos_migrator SET search_path = public, pg_catalog")
            cursor.execute("ALTER ROLE cdos_runtime SET search_path = public, pg_catalog")
            cursor.execute("ALTER ROLE cdos_audit_append SET search_path = public, pg_catalog")


if __name__ == "__main__":
    provision()
