"""ENG-025: compose.yaml hardening, checked by parsing the file (S02b config layer, V15).

This verifies declared configuration only. Runtime egress denial of a started container is a
separate, runtime check (see docs/evidence/ENG-025-OPERABILITY.md).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PINNED = (
    "postgres:16.16-bookworm@sha256:"
    "cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37"
)


@pytest.fixture(scope="module")
def compose() -> dict[str, Any]:
    loaded = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def services(compose: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return compose["services"]


def test_postgres_is_pinned_and_health_checked(compose: dict[str, Any]) -> None:
    postgres = services(compose)["postgres"]
    assert postgres["image"] == PINNED
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert PINNED in ci  # compose and CI use the same digest
    assert postgres["healthcheck"]["test"][0] == "CMD-SHELL"
    assert "pg_isready" in postgres["healthcheck"]["test"][1]
    assert postgres["environment"]["POSTGRES_USER"] != "postgres"


def test_only_loopback_ports_are_published(compose: dict[str, Any]) -> None:
    for name, service in services(compose).items():
        for port in service.get("ports", []):
            assert isinstance(port, str) and port.startswith("127.0.0.1:"), name
        assert service.get("network_mode") is None, name
        assert not service.get("privileged", False), name
        assert "no-new-privileges:true" in service.get("security_opt", []), name


def test_app_has_no_egress_and_least_privilege(compose: dict[str, Any]) -> None:
    app = services(compose)["app"]
    networks = compose["networks"]
    assert app["networks"] == ["cdos-internal"]
    assert networks["cdos-internal"]["internal"] is True
    assert "ports" not in app and "expose" not in app
    assert app["user"] == "10001:10001"
    assert app["read_only"] is True and app["cap_drop"] == ["ALL"]
    assert app["profiles"] == ["app"]  # opt-in, never started by a plain `up`
    env = app["environment"]
    for flag in (
        "CDOS_EXTERNAL_MODEL_ENABLED",
        "CDOS_SOURCE_WRITE_ENABLED",
        "CDOS_LIVE_CONNECTORS_ENABLED",
        "CDOS_EXTERNAL_NETWORK_ENABLED",
    ):
        assert env[flag] == "false"
    assert app["depends_on"]["postgres"]["condition"] == "service_healthy"


def test_no_literal_secrets(compose: dict[str, Any]) -> None:
    for name, service in services(compose).items():
        for key, value in (service.get("environment") or {}).items():
            if re.search(r"PASSWORD|SECRET|TOKEN|KEY", key):
                assert re.fullmatch(r"\$\{[A-Z0-9_]+:\?[^}]+\}", str(value)), (name, key)
    text = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    assert "postgresql://" not in text
