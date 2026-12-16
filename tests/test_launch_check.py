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


@pytest.mark.parametrize(
    "output",
    [
        "Loaded image: cdos-artifact:0.4.0\n",
        "Loaded image ID: sha256:" + "a" * 64 + "\n",
    ],
)
def test_loaded_reference_accepts_one_image(output: str) -> None:
    assert load().loaded_reference(output) == output.split(":", 1)[1].strip()


@pytest.mark.parametrize(
    "output", ["", "Loaded image: a:1\nLoaded image: b:2\n", "Loaded image: \n", "noise\n"]
)
def test_loaded_reference_refuses_zero_or_many_images(output: str) -> None:
    module = load()
    with pytest.raises(module.CheckFailed):
        module.loaded_reference(output)


@pytest.mark.parametrize(
    "extra",
    [
        ["--image-archive", "missing.tar"],
        ["--image-id", "sha256:" + "a" * 64],
        ["--image-archive", "{archive}", "--image-id", "sha256:short"],
        ["--image-archive", "missing.tar", "--image-id", "sha256:" + "a" * 64],
    ],
)
def test_artifact_arguments_are_validated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str]
) -> None:
    module = load()
    archive = tmp_path / "image.tar"
    archive.write_bytes(b"synthetic")
    args = [a.replace("{archive}", str(archive)) for a in extra]
    monkeypatch.setattr(module.Launch, "build", lambda self: pytest.fail("must not start"))
    monkeypatch.setattr(sys, "argv", ["launch_check.py", "--output", str(tmp_path), *args])
    with pytest.raises(SystemExit) as exit_info:
        module.main()
    assert exit_info.value.code == 2


def _fake_docker(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch, loaded_id: str
) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(
        args: list[str], env: dict[str, str], *, timeout: int = 900, capture: bool = True
    ) -> str:
        calls.append(args[1:])
        if args[1] == "load":
            return "Loaded image: cdos-artifact:0.4.0\n"
        if args[1:4] == ["image", "inspect", "-f"]:
            return loaded_id if args[4] == "{{.Id}}" else "10001:10001"
        return "0" * 40

    class Absent:
        returncode = 1

    monkeypatch.setattr(module, "_run", run)
    monkeypatch.setattr(module, "_bin", lambda name: name)
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: Absent())
    return calls


def test_artifact_load_matches_id_and_never_builds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load()
    expected = "sha256:" + "b" * 64
    calls = _fake_docker(module, monkeypatch, expected)
    archive = tmp_path / "image.tar"
    archive.write_bytes(b"synthetic")
    launch = module.Launch(tmp_path, archive, expected)
    launch.build()
    step = launch.report["steps"]["load"]
    assert step["image_id_matches"] and step["rebuilt"] is False
    assert launch.image_id == expected
    assert not any(c[0] == "build" for c in calls)
    assert ["image", "rm", "cdos-artifact:0.4.0"] in calls


def test_artifact_load_refuses_a_different_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load()
    _fake_docker(module, monkeypatch, "sha256:" + "c" * 64)
    archive = tmp_path / "image.tar"
    archive.write_bytes(b"synthetic")
    launch = module.Launch(tmp_path, archive, "sha256:" + "b" * 64)
    with pytest.raises(module.CheckFailed):
        launch.build()
    assert launch.image_id == "sha256:" + "c" * 64  # cleanup removes what was loaded


def test_artifact_load_refuses_when_image_already_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load()
    calls = _fake_docker(module, monkeypatch, "sha256:" + "b" * 64)

    class Present:
        returncode = 0

    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: Present())
    archive = tmp_path / "image.tar"
    archive.write_bytes(b"synthetic")
    launch = module.Launch(tmp_path, archive, "sha256:" + "b" * 64)
    with pytest.raises(module.CheckFailed):
        launch.build()
    assert not any(c[0] == "load" for c in calls) and launch.image_id is None
