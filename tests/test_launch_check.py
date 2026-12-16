"""ENG-025B: the launch check always cleans up and writes its report on any failure."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

from cdos.ops.backup import BackupError

ROOT = Path(__file__).resolve().parents[1]


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "launch_check_under_test", ROOT / "scripts" / "launch_check.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("error", [BackupError("dump checksum mismatch"), RuntimeError("boom")])
def test_failure_runs_cleanup_and_writes_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    module = load()
    calls: list[str] = []
    for name in ("build", "start_and_migrate", "start_app", "egress", "demo", "restart"):
        monkeypatch.setattr(module.Launch, name, lambda self, n=name: calls.append(n))

    def failing(self: object) -> None:
        raise error

    monkeypatch.setattr(module.Launch, "backup_restore", failing)
    monkeypatch.setattr(module.Launch, "teardown", lambda self: calls.append("teardown"))
    monkeypatch.setattr(module.Launch, "emergency_cleanup", lambda self: calls.append("cleanup"))
    monkeypatch.setattr(sys, "argv", ["launch_check.py", "--output", str(tmp_path)])

    assert module.main() == 1
    assert calls[-1] == "cleanup" and "teardown" not in calls
    report = json.loads((tmp_path / "launch-check.json").read_text(encoding="utf-8"))
    assert report["passed"] is False
    assert report["failure"].startswith(type(error).__name__)
    assert "finished_at" in report


def test_success_writes_report_without_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load()
    calls: list[str] = []
    for name in (
        "build", "start_and_migrate", "start_app", "egress", "demo", "restart",
        "backup_restore", "teardown",
    ):  # fmt: skip
        monkeypatch.setattr(module.Launch, name, lambda self, n=name: calls.append(n))
    monkeypatch.setattr(module.Launch, "emergency_cleanup", lambda self: calls.append("cleanup"))
    monkeypatch.setattr(sys, "argv", ["launch_check.py", "--output", str(tmp_path)])
    assert module.main() == 0
    assert "cleanup" not in calls
    assert json.loads((tmp_path / "launch-check.json").read_text(encoding="utf-8"))["passed"]
