"""V14 real-browser harness guards (UI-001, S01). The harness is development tooling only."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "scripts" / "v14_browser_harness.py"


def _run(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed interpreter and script; test-built args
        [sys.executable, str(HARNESS), *args],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
    )


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CDOS_")}
    env.update(extra)
    return env


def test_state_file_inside_repository_is_refused() -> None:
    result = _run(["--state-out", str(ROOT / "build" / "v14-state.json")], _env())
    assert result.returncode != 0
    assert "outside the repository" in result.stderr


def test_database_mode_refuses_non_loopback_urls(tmp_path: Path) -> None:
    remote = "postgresql+psycopg://synthetic@db.example.invalid:5432/cdos"
    env = _env(
        CDOS_TEST_DATABASE_URL=remote,
        CDOS_AUDIT_DATABASE_URL=remote,
        CDOS_DATABASE_ADMIN_URL=remote,
    )
    result = _run(["--database", "--state-out", str(tmp_path / "state.json")], env)
    assert result.returncode != 0
    assert "loopback test database" in result.stderr
    assert not (tmp_path / "state.json").exists()


def test_database_mode_refuses_missing_urls(tmp_path: Path) -> None:
    result = _run(["--database", "--state-out", str(tmp_path / "state.json")], _env())
    assert result.returncode != 0
    assert "loopback test database" in result.stderr


def _harness_module() -> ModuleType:
    import importlib.util

    spec = importlib.util.spec_from_file_location("v14_browser_harness", HARNESS)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_token_file_is_created_once_private_and_then_reused(tmp_path: Path) -> None:
    harness = _harness_module()
    path = tmp_path / "config" / "dev-token"
    first = harness.load_or_create_token(path)
    assert harness.TOKEN_PATTERN.fullmatch(first)
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert harness.load_or_create_token(path) == first


def test_token_file_with_loose_permissions_is_refused(tmp_path: Path) -> None:
    harness = _harness_module()
    path = tmp_path / "dev-token"
    harness.load_or_create_token(path)
    path.chmod(0o644)
    with pytest.raises(SystemExit, match="chmod 600"):
        harness.load_or_create_token(path)


def test_malformed_token_file_is_refused_without_echoing_it(tmp_path: Path) -> None:
    harness = _harness_module()
    path = tmp_path / "dev-token"
    path.write_text("not-a-credential\n", encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(SystemExit) as raised:
        harness.load_or_create_token(path)
    assert "not-a-credential" not in str(raised.value)


def test_token_file_inside_repository_is_refused() -> None:
    harness = _harness_module()
    with pytest.raises(SystemExit, match="outside the repository"):
        harness.load_or_create_token(ROOT / "build" / "dev-token")
    assert not (ROOT / "build" / "dev-token").exists()


def test_token_file_needs_database_mode(tmp_path: Path) -> None:
    result = _run(
        ["--state-out", str(tmp_path / "s.json"), "--token-file", str(tmp_path / "t")], _env()
    )
    assert result.returncode != 0
    assert "--database mode only" in result.stderr
    assert not (tmp_path / "t").exists()


def test_stable_token_signs_in_only_the_tenant_a_analyst(tmp_path: Path) -> None:
    harness = _harness_module()
    from harness import build_harness
    from harness.identities import generate_credential

    token = harness.load_or_create_token(tmp_path / "dev-token")

    def credential(key: str) -> str:
        return token if key == harness.STABLE_PRINCIPAL else generate_credential(key)

    for _ in range(2):  # a restart rebuilds the harness and the same token still works
        ids = build_harness(credential_factory=credential).identity
        assert ids.credential("a.analyst") == token
        assert ids.credential("b.analyst") != token
        context = ids.authenticate("a.analyst")
        assert str(context.actor_id) == "442e1714-2861-5c1e-a4bf-3a79ea8cf400"
        assert str(context.tenant_id) == "00000000-0000-4000-8000-00000000000a"
