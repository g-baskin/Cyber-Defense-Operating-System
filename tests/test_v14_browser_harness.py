"""V14 real-browser harness guards (UI-001, S01). The harness is development tooling only."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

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
