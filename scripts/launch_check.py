"""Containerized launch check for V15 and S02b (ENG-025B). Synthetic, local, offline runtime.

Runs, under a unique compose project with generated credentials held only in this process:

1. record build-input digests and build the app image (pinned bases; network only at build);
2. start PostgreSQL (loopback port chosen at random), provision roles and migrate from the host
   (the documented runbook path);
3. start the app on the internal network and wait for readiness;
4. S02b: run scripts/egress_probe.py inside the app container (public TCP and DNS must fail,
   internal PostgreSQL must work);
5. run the ENG-016 demo end to end inside a container of the app image on the internal network
   (repository mounted read-only; loopback relay to the internal PostgreSQL service);
6. restart (stop/start) and confirm the data and readiness survive;
7. back up, drop, restore and verify the containerized database (cdos.ops.backup);
8. tear down (``down -v``), remove the built image by exact ID, and confirm nothing is left.

Artifact mode (``--image-archive`` with ``--image-id``) replaces step 1: it loads a saved image
archive, requires the loaded image ID to equal the expected one and never rebuilds. It refuses to
start if that image already exists locally, so the run proves the archive and not a cached build.

Writes ``launch-check.json`` (no credentials or URLs) and the demo output to ``--output``.
Requires Docker and uv on the host; it is not wired into CI. Exit status 0 only if every step
passed.

    uv run --frozen python scripts/launch_check.py --output build/launch-check
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess  # noqa: S404 - fixed argument vectors, no shell
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from cdos.ops.backup import Target, backup, drop_database, repository_head, restore, verify

ROOT = Path(__file__).resolve().parents[1]
BUILD_INPUTS = (
    "Dockerfile",
    ".dockerignore",
    "compose.yaml",
    "pyproject.toml",
    "uv.lock",
    "requirements.lock",
    "web/package.json",
    "web/package-lock.json",
)
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
COUNT_TABLES = ("evidence_record", "audit_event", "finding", "job_run", "tenant_resource")


class CheckFailed(Exception):
    pass


def _bin(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise CheckFailed(f"{name} is not available")
    return path


def _run(args: list[str], env: dict[str, str], *, timeout: int = 900, capture: bool = True) -> str:
    result = subprocess.run(  # noqa: S603 - fixed argument vectors built here
        args, env=env, cwd=ROOT, capture_output=capture, text=True, timeout=timeout, check=False
    )
    if result.returncode != 0:
        tail = (result.stderr or "")[-400:] if capture else ""
        raise CheckFailed(f"command failed: {' '.join(args[:4])} ... {_scrub(tail, env)}")
    return result.stdout if capture else ""


def _scrub(text: str, env: dict[str, str]) -> str:
    for key, value in env.items():
        if key.startswith("CDOS_") and ("PASSWORD" in key or "URL" in key) and value:
            text = text.replace(value, "[redacted]")
    return text


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def loaded_reference(output: str) -> str:
    """The single image reference reported by ``docker load``; anything else is refused."""
    refs = [
        line.split(":", 1)[1].strip()
        for line in output.splitlines()
        if line.startswith(("Loaded image:", "Loaded image ID:"))
    ]
    if len(refs) != 1 or not refs[0]:
        raise CheckFailed("image archive must contain exactly one image")
    return refs[0]


def _wait(predicate: Callable[[], bool], what: str, seconds: int = 180) -> float:
    started = time.monotonic()
    while time.monotonic() - started < seconds:
        if predicate():
            return round(time.monotonic() - started, 1)
        time.sleep(1)
    raise CheckFailed(f"timed out waiting for {what}")


class Launch:
    def __init__(
        self, output: Path, archive: Path | None = None, expected_id: str | None = None
    ) -> None:
        self.output = output
        self.archive = archive
        self.expected_id = expected_id
        self.project = f"cdos-launch-{secrets.token_hex(4)}"
        self.image = f"{self.project}:check"
        self.port = _free_port()
        pw = {k: secrets.token_urlsafe(32) for k in ("boot", "mig", "rt", "aud")}
        local = f"127.0.0.1:{self.port}/cdos"
        self.env = os.environ | {
            "CDOS_POSTGRES_BOOTSTRAP_PASSWORD": pw["boot"],
            "CDOS_MIGRATOR_PASSWORD": pw["mig"],
            "CDOS_RUNTIME_PASSWORD": pw["rt"],
            "CDOS_AUDIT_APPEND_PASSWORD": pw["aud"],
            "CDOS_POSTGRES_HOST_PORT": str(self.port),
            "CDOS_APP_IMAGE": self.image,
            "CDOS_DATABASE_ADMIN_URL": f"postgresql://cdos_bootstrap:{pw['boot']}@{local}",
            "CDOS_MIGRATOR_DATABASE_URL": (
                f"postgresql+psycopg://cdos_migrator:{pw['mig']}@{local}"
            ),
            "CDOS_APP_RUNTIME_DATABASE_URL": (
                f"postgresql+psycopg://cdos_runtime:{pw['rt']}@postgres:5432/cdos"
            ),
            "CDOS_APP_AUDIT_DATABASE_URL": (
                f"postgresql+psycopg://cdos_audit_append:{pw['aud']}@postgres:5432/cdos"
            ),
        }
        self.demo_env = {
            "CDOS_RUNTIME_DATABASE_URL": (
                f"postgresql+psycopg://cdos_runtime:{pw['rt']}@127.0.0.1:5432/cdos"
            ),
            "CDOS_AUDIT_DATABASE_URL": (
                f"postgresql+psycopg://cdos_audit_append:{pw['aud']}@127.0.0.1:5432/cdos"
            ),
        }
        self.image_id: str | None = None
        self.override = output / "compose.networks.yaml"
        self.report: dict[str, Any] = {
            "check": "eng025b-launch",
            "started_at": datetime.now(UTC).isoformat(),
            "steps": {},
        }

    def compose_args(self) -> list[str]:
        return [_bin("docker"), "compose", "-p", self.project, "-f", "compose.yaml",
                "-f", str(self.override), "--profile", "app"]  # fmt: skip

    def compose(self, *args: str, timeout: int = 900) -> str:
        return _run([*self.compose_args(), *args], self.env, timeout=timeout)

    def write_network_override(self) -> None:
        """Explicit small subnets, so the check works when Docker's default pools are
        exhausted by other projects. Chosen to avoid every subnet already in use."""
        docker = _bin("docker")
        ids = _run([docker, "network", "ls", "-q"], self.env).split()
        used = [
            ipaddress.ip_network(subnet)
            for subnet in _run(
                [docker, "network", "inspect", "-f",
                 "{{range .IPAM.Config}}{{.Subnet}} {{end}}", *ids],
                self.env,
            ).split()
            if ":" not in subnet
        ]  # fmt: skip
        for _ in range(200):
            block = ipaddress.ip_network(f"10.254.{secrets.randbelow(256)}.0/27")
            if not any(block.overlaps(net) for net in used):
                host, internal = list(block.subnets(new_prefix=28))
                break
        else:
            raise CheckFailed("no free private subnet for the check")
        self.override.write_text(
            "networks:\n"
            f"  cdos-host:\n    ipam:\n      config:\n        - subnet: {host}\n"
            f"  cdos-internal:\n    ipam:\n      config:\n        - subnet: {internal}\n",
            encoding="utf-8",
        )
        self.report["steps"]["networks"] = {"cdos-host": str(host), "cdos-internal": str(internal)}

    def container(self, service: str) -> str:
        cid = self.compose("ps", "-q", service).strip()
        if not re.fullmatch(r"[0-9a-f]{64}", cid):
            raise CheckFailed(f"{service} container not found")
        return cid

    def health(self, service: str) -> str:
        return _run(
            [_bin("docker"), "inspect", "-f", "{{.State.Health.Status}}", self.container(service)],
            self.env,
        ).strip()

    def counts(self) -> dict[str, int]:
        with psycopg.connect(self.env["CDOS_DATABASE_ADMIN_URL"]) as connection:
            return {
                table: int(connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0])  # type: ignore[index]  # noqa: S608
                for table in COUNT_TABLES
            }

    # ------------------------------------------------------------------------- steps

    def build(self) -> None:
        if self.archive is not None:
            self.load()
            return
        inputs = {name: _sha256(ROOT / name) for name in BUILD_INPUTS}
        bases = re.findall(
            r"^FROM\s+(\S+@sha256:[0-9a-f]{64})", (ROOT / "Dockerfile").read_text(), re.M
        )
        _run([_bin("docker"), "build", "-q", "-t", self.image, "."], self.env, timeout=1800)
        self.image_id = _run(
            [_bin("docker"), "image", "inspect", "-f", "{{.Id}}", self.image], self.env
        ).strip()
        user = _run(
            [_bin("docker"), "image", "inspect", "-f", "{{.Config.User}}", self.image], self.env
        ).strip()
        git = _run([_bin("git"), "rev-parse", "HEAD"], self.env).strip()
        dirty = bool(_run([_bin("git"), "status", "--porcelain"], self.env).strip())
        self.report["steps"]["build"] = {
            "commit": git,
            "worktree_dirty": dirty,
            "input_sha256": inputs,
            "base_images": sorted(set(bases)),
            "image_id": self.image_id,
            "image_user": user,
        }

    def load(self) -> None:
        docker = _bin("docker")
        assert self.archive is not None and self.expected_id is not None  # noqa: S101 - set together
        present = subprocess.run(  # noqa: S603
            [docker, "image", "inspect", self.expected_id], capture_output=True, check=False
        )
        if present.returncode == 0:
            raise CheckFailed(
                "expected image already exists locally; remove it to prove the archive"
            )
        archive_sha256 = _sha256(self.archive)
        reference = loaded_reference(
            _run([docker, "load", "-q", "-i", str(self.archive)], self.env, timeout=900)
        )
        image_id = _run([docker, "image", "inspect", "-f", "{{.Id}}", reference], self.env).strip()
        self.image_id = image_id  # cleanup removes what was loaded, even on a mismatch
        if image_id != self.expected_id:
            raise CheckFailed("loaded image ID does not match the expected image ID")
        _run([docker, "tag", image_id, self.image], self.env)
        if not reference.startswith("sha256:"):
            # Keep only the check's own tag so teardown can remove the image by ID.
            _run([docker, "image", "rm", reference], self.env)
        user = _run(
            [docker, "image", "inspect", "-f", "{{.Config.User}}", self.image], self.env
        ).strip()
        self.report["steps"]["load"] = {
            "commit": _run([_bin("git"), "rev-parse", "HEAD"], self.env).strip(),
            "archive_sha256": archive_sha256,
            "expected_image_id": self.expected_id,
            "image_id": image_id,
            "image_id_matches": True,
            "rebuilt": False,
            "image_user": user,
        }

    def start_and_migrate(self) -> None:
        self.write_network_override()
        self.compose("up", "-d", "--no-build", "postgres")
        took = _wait(lambda: self.health("postgres") == "healthy", "postgres health")
        uv = _bin("uv")
        for script in ("scripts/database_preflight.py", "scripts/provision_database.py"):
            _run([uv, "run", "--frozen", "python", script], self.env)
        _run([uv, "run", "--frozen", "alembic", "upgrade", "head"], self.env)
        with psycopg.connect(self.env["CDOS_DATABASE_ADMIN_URL"]) as connection:
            head = connection.execute("SELECT version_num FROM alembic_version").fetchone()
        published = self.compose("port", "postgres", "5432").strip()
        self.report["steps"]["database"] = {
            "healthy_after_s": took,
            "migration_head": head[0] if head else None,
            "repository_head": repository_head(ROOT),
            "published_binding_is_loopback": published.startswith("127.0.0.1:"),
        }
        if not self.report["steps"]["database"]["published_binding_is_loopback"]:
            raise CheckFailed("postgres published beyond loopback")

    def start_app(self) -> None:
        self.compose("up", "-d", "--no-build", "app")
        took = _wait(lambda: self.health("app") == "healthy", "app readiness")
        cid = self.container("app")
        inspect = json.loads(_run([_bin("docker"), "inspect", cid], self.env))[0]
        networks = sorted(inspect["NetworkSettings"]["Networks"])
        self.report["steps"]["app"] = {
            "ready_after_s": took,
            "networks": networks,
            "published_ports": inspect["NetworkSettings"]["Ports"] or {},
            "read_only_rootfs": inspect["HostConfig"]["ReadonlyRootfs"],
            "user": inspect["Config"]["User"],
            "cap_drop": inspect["HostConfig"]["CapDrop"],
        }

    def egress(self) -> None:
        probe = (ROOT / "scripts" / "egress_probe.py").read_text(encoding="utf-8")
        out = self.compose("exec", "-T", "app", "python", "-c", probe, timeout=120)
        result = json.loads(out.strip().splitlines()[-1])
        passed = (
            result["tcp_1.1.1.1:443"].startswith("failed")
            and result["tcp_8.8.8.8:53"].startswith("failed")
            and result["dns_example.com"].startswith("failed")
            and result["dns_pypi.org"].startswith("failed")
            and result["tcp_postgres:5432"] == "connected"
            and result["sql_postgres_runtime_role"] == "ok"
        )
        self.report["steps"]["egress_probe"] = {"result": result, "passed": passed}
        if not passed:
            raise CheckFailed("egress probe did not match the expected boundary")

    def demo(self) -> None:
        out = self.output / "demo"
        out.mkdir(parents=True, exist_ok=True)
        out.chmod(0o777)  # the image runs as uid 10001
        env_args = [arg for key in self.demo_env for arg in ("-e", key)]
        started = time.monotonic()
        stdout = _run(
            [*self.compose_args(), "run", "--rm", "--no-deps", "-T", "-v", f"{ROOT}:/src:ro", "-v",
             f"{out}:/out", "-w", "/src", *env_args, "app", "python",
             "/src/scripts/container_db_forward.py", "--", "python",
             "/src/scripts/demo_vertical_slice.py", "--output", "/out"],
            self.env | self.demo_env, timeout=900,
        )  # fmt: skip
        (self.output / "demo-stdout.txt").write_text(
            _scrub(stdout, self.env | self.demo_env), encoding="utf-8"
        )
        self.report["steps"]["demo"] = {
            "exit": 0,
            "seconds": round(time.monotonic() - started, 1),
            "outputs": sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()),
            "counts_after": self.counts(),
        }

    def restart(self) -> None:
        before = self.counts()
        self.compose("stop")
        self.compose("start")
        _wait(lambda: self.health("postgres") == "healthy", "postgres after restart")
        took = _wait(lambda: self.health("app") == "healthy", "app after restart")
        after = self.counts()
        self.report["steps"]["restart"] = {
            "counts_before": before,
            "counts_after": after,
            "data_kept": before == after,
            "ready_after_s": took,
        }
        if before != after:
            raise CheckFailed("data changed across restart")

    def backup_restore(self) -> None:
        self.compose("stop", "app")
        target = Target(self.container("postgres"), superuser="cdos_bootstrap")
        admin = self.env["CDOS_DATABASE_ADMIN_URL"]
        manifest_path = backup(target, admin, self.output / "backup")
        drop_database(target)
        manifest = restore(target, admin, manifest_path)
        report = verify(admin, manifest, repository_head(ROOT))
        self.compose("start", "app")
        took = _wait(lambda: self.health("app") == "healthy", "app after restore")
        self.report["steps"]["backup_restore"] = {
            "dump_sha256": manifest["sha256"],
            "verify": report,
            "ready_after_s": took,
        }
        for path in (self.output / "backup").iterdir():
            path.unlink()  # unencrypted synthetic dump: do not leave it behind
        (self.output / "backup").rmdir()

    def teardown(self) -> None:
        self.compose("down", "-v", "--remove-orphans", timeout=300)
        docker = _bin("docker")
        label = f"label=com.docker.compose.project={self.project}"
        left = {
            kind: _run([docker, kind, "ls", "-q", "--filter", label]
                       if kind != "container" else [docker, "ps", "-aq", "--filter", label],
                       self.env).split()
            for kind in ("container", "volume", "network")
        }  # fmt: skip
        removed = False
        if self.image_id:
            _run([docker, "image", "rm", self.image_id], self.env)
            probe = subprocess.run(  # noqa: S603
                [docker, "image", "inspect", self.image_id], capture_output=True, check=False
            )
            removed = probe.returncode != 0
        self.report["steps"]["teardown"] = {
            "leftover": left,
            "image_removed": removed,
            "passed": not any(left.values()) and removed,
        }
        if not self.report["steps"]["teardown"]["passed"]:
            raise CheckFailed("teardown left resources behind")

    def emergency_cleanup(self) -> None:
        try:
            self.compose("down", "-v", "--remove-orphans", timeout=300)
        except Exception:  # noqa: BLE001, S110 - best-effort cleanup after a failure
            pass
        if self.image_id:
            try:
                subprocess.run(  # noqa: S603
                    [_bin("docker"), "image", "rm", self.image_id],
                    capture_output=True,
                    check=False,
                )
            except Exception:  # noqa: BLE001, S110 - best-effort cleanup after a failure
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Containerized V15/S02b launch check")
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "launch-check")
    parser.add_argument("--image-archive", type=Path, help="saved image (docker save) to load")
    parser.add_argument("--image-id", help="expected sha256 image ID of the archive")
    args = parser.parse_args()
    if (args.image_archive is None) != (args.image_id is None):
        parser.error("--image-archive and --image-id go together")
    if args.image_id is not None and not IMAGE_ID.match(args.image_id):
        parser.error("--image-id must be sha256:<64 hex>")
    if args.image_archive is not None and not args.image_archive.is_file():
        parser.error("--image-archive must be an existing file")
    args.output.mkdir(parents=True, exist_ok=True)
    archive = args.image_archive.resolve() if args.image_archive else None
    launch = Launch(args.output.resolve(), archive, args.image_id)
    status = 1
    try:
        steps = (
            launch.build,
            launch.start_and_migrate,
            launch.start_app,
            launch.egress,
            launch.demo,
            launch.restart,
            launch.backup_restore,
            launch.teardown,
        )
        for step in steps:
            print(f"step {step.__name__} ...", flush=True)
            step()
        status = 0
    except Exception as error:  # noqa: BLE001 - any failure (BackupError included) is reported
        launch.report["failure"] = _scrub(f"{type(error).__name__}: {error}", launch.env)
    finally:
        # Runs on success, on any exception and on interruption: clean up after a failure and
        # always write the report.
        if status != 0:
            launch.emergency_cleanup()
        launch.report["passed"] = status == 0
        launch.report["finished_at"] = datetime.now(UTC).isoformat()
        (args.output / "launch-check.json").write_text(
            json.dumps(launch.report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(json.dumps({"passed": status == 0, "report": str(args.output / "launch-check.json")}))
    return status


if __name__ == "__main__":
    sys.exit(main())
