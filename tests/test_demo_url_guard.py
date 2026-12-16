"""ENG-016 demo database-destination guard: libpq redirection bypasses are refused (S02b).

Unit tests only; no database or network. The URLs use documentation addresses and invented
placeholder credentials.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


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
BASE = "postgresql+psycopg://cdos_runtime:placeholder@127.0.0.1:5432/cdos"


@pytest.mark.parametrize(
    "url",
    [
        BASE,
        "postgresql://cdos_runtime:placeholder@localhost:5432/cdos",
        "postgresql+psycopg://cdos_runtime:placeholder@[::1]:5432/cdos",
        "postgresql+psycopg://cdos_runtime:placeholder@127.0.0.1/cdos",
        BASE + "?sslmode=disable&connect_timeout=5&application_name=cdos-demo",
        # An "@" inside the password does not hide the real host.
        "postgresql+psycopg://cdos_runtime:pl@ce@127.0.0.1:5432/cdos",
    ],
)
def test_single_loopback_destination_is_accepted(url: str) -> None:
    assert demo.require_loopback_url(url, "db") == url


@pytest.mark.parametrize(
    ("url", "case"),
    [
        (BASE + "?hostaddr=203.0.113.10", "hostaddr query override"),
        (BASE + "?host=203.0.113.10", "host query override"),
        (BASE + "?host=/tmp", "unix socket via host query"),
        (BASE + "?port=5432,5433", "port list query"),
        (BASE + "?service=remote", "service query"),
        (BASE + "?servicefile=/tmp/pg_service.conf", "servicefile query"),
        (BASE + "?HOSTADDR=203.0.113.10", "case-variant override"),
        (BASE + "?options=-c%20search_path%3Dx", "option not on the allowlist"),
        (BASE + "?sslmode=disable&hostaddr=203.0.113.10", "override after an allowed option"),
        (BASE + "?hostaddr", "blank override key"),
        (
            "postgresql+psycopg://cdos_runtime:placeholder@127.0.0.1:5432,203.0.113.10:5432/cdos",
            "multi-host netloc",
        ),
        (
            "postgresql+psycopg://cdos_runtime:placeholder@127.0.0.1,203.0.113.10/cdos",
            "multi-host netloc without ports",
        ),
        ("postgresql+psycopg://cdos_runtime:placeholder@/cdos", "empty host (socket default)"),
        ("postgresql+psycopg://cdos_runtime:placeholder@%2Ftmp/cdos", "encoded socket path host"),
        ("postgresql+psycopg://cdos_runtime:placeholder@203.0.113.10:5432/cdos", "remote host"),
        ("postgresql+psycopg://cdos_runtime:placeholder@127.0.0.2:5432/cdos", "non-listed host"),
        ("postgresql+psycopg://cdos_runtime:placeholder@127.0.0.1:99999/cdos", "invalid port"),
        ("postgresqlx://cdos_runtime:placeholder@127.0.0.1:5432/cdos", "unexpected scheme"),
        ("mysql://cdos_runtime:placeholder@127.0.0.1:5432/cdos", "not PostgreSQL"),
        (BASE + "#hostaddr=203.0.113.10", "fragment"),
    ],
)
def test_libpq_destination_bypasses_are_refused(url: str, case: str) -> None:
    with pytest.raises(demo.DemoError) as error:
        demo.require_loopback_url(url, "db")
    assert "placeholder" not in str(error.value), case
    assert "203.0.113.10" not in str(error.value), case


@pytest.mark.parametrize(
    "variable", ["PGHOST", "PGHOSTADDR", "PGPORT", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR"]
)
def test_libpq_destination_environment_is_refused(variable: str) -> None:
    with pytest.raises(demo.DemoError) as error:
        demo.reject_libpq_destination_env({variable: "203.0.113.10"})
    assert variable in str(error.value) and "203.0.113.10" not in str(error.value)


def test_unrelated_or_empty_environment_is_accepted() -> None:
    demo.reject_libpq_destination_env({"PGHOSTADDR": "", "PATH": "/usr/bin"})


def test_engines_refuse_libpq_environment_before_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CDOS_RUNTIME_DATABASE_URL", BASE)
    monkeypatch.setenv("CDOS_AUDIT_DATABASE_URL", BASE)
    monkeypatch.setenv("PGHOSTADDR", "203.0.113.10")
    with pytest.raises(demo.DemoError):
        demo.engines_from_environment()
