# ENG-025B evidence: containerized launch, egress probe and lifecycle

**Status:** S02b **pass** (runtime probe executed). V15: every step of the local launch flow passed, but the test stays **blocked** on its first clause: building from *approved* artifacts in a *controlled* environment (artifact approval and signing are ENG-026). Automated local run on 2026-12-16. Independent review is outstanding; this is not acceptance.
**Trace:** V15, S02b (also exercises S02c, S04, S09c, S12); TB-01/02; POL-02, POL-07, POL-08; REG-02, REG-09. Builds on ENG-025 (#43) and ENG-016 (demo).

## What was added

- **`Dockerfile`** (multi-stage, every base pinned by digest; see [dependency baseline](../DEPENDENCY-BASELINE.md)):
  - Node 22.17.0 builds `web/dist` with `npm ci`.
  - The `astral/uv` 0.13.15 binary runs `uv sync --frozen --no-dev` from `uv.lock`.
  - The runtime is `python:3.13.18-slim-bookworm`, holding only the virtual environment and the built web files. It runs as uid 10001 with no secrets, and its HEALTHCHECK calls `/health/ready`.
  - `.dockerignore` excludes VCS data, environments, tests, docs, fixtures, scripts, local output and key material.
- **`cdos.api.serve`:** the container entrypoint. It wires readiness to bounded probes of both the runtime and audit roles, and protected audit using the runtime and audit URLs from the environment. Development identity has no sessions, so every authenticated request is refused. The server binds loopback.
- **`compose.yaml`:**
  - the image name and the Postgres loopback port are parameters (still loopback-only);
  - the app receives internal-network database URLs only from the operator's environment;
  - the app healthcheck uses readiness.
- **Scripts:**
  - `scripts/launch_check.py` drives the flow;
  - `scripts/egress_probe.py` is the S02b probe;
  - `scripts/container_db_forward.py` is a loopback relay to one fixed internal service name. It lets the unchanged ENG-016 demo, which accepts only loopback database URLs, run inside the container. The demo's own guard is not weakened.

## Executed run

`uv run --frozen python scripts/launch_check.py --output build/launch-check` ran on 2026-12-16 from 06:43:24 to 06:45:05 UTC, on Docker Desktop (macOS, linux/amd64 engine), at commit `84786a3e` with a clean worktree. This run includes the review fixes and the rebase onto main (with #43 merged); the earlier runs at previous commits also passed. **Result: passed.** The full report is [`evidence/launch/eng025b-launch-check.json`](../../evidence/launch/eng025b-launch-check.json) and the demo output is [`eng025b-demo-summary.txt`](../../evidence/launch/eng025b-demo-summary.txt).

| Step | Result |
|---|---|
| Build | Image `sha256:088d824ec6d08ae959457d92080ccb5007051df4177c70f0a1a6e5717c08a8b6`, user `10001:10001`. SHA-256 of the inputs (Dockerfile, .dockerignore, compose.yaml, pyproject.toml, uv.lock, requirements.lock, web/package.json, web/package-lock.json) and the three base digests are in the report |
| Database | Healthy after 6.2 s; published on loopback only; provisioned and migrated from the host to `20261216_0014` (equals the repository head) |
| App | Ready after 10.4 s; readiness requires bounded `SELECT 1` probes on both the runtime and the audit role. Only on the `cdos-internal` network; no published port; read-only root filesystem; all capabilities dropped |
| S02b egress probe (inside the app container) | TCP `1.1.1.1:443` and `8.8.8.8:53` failed (`OSError`); DNS for `example.com` and `pypi.org` failed (`gaierror`); TCP `postgres:5432` connected; authenticated `SELECT` as `cdos_runtime` succeeded |
| Demo (ENG-016, inside an app-image container, offline) | Exit 0 in 8.4 s. Tenant A: one source partial, and the throttled source stopped at the retry cap (`retry_limit_reached`, not a success), with 6 findings. Tenant B: one source complete, 2 findings. Both reports were sealed confidential and exported to their own tenant; all 4 cross-tenant export probes were denied. Summary digest `f993b37b…` |
| Restart (stop/start) | Row counts identical before and after (audit 117, evidence 5, findings 8, jobs 3); ready again after 11.5 s |
| Backup/restore (containerized DB) | Single-snapshot dump `045ed030…`; database dropped, restored into a fresh database and verified (head, counts, 117 audit digests, 5 evidence seals); app ready again after 10.7 s; the dump was deleted afterwards |
| Teardown | `down -v` left no container, volume or network with the project label; the built image was removed by exact ID |

A first attempt stopped at network creation because Docker's default address pools were exhausted by other local projects. Its cleanup removed everything it had created. The script now picks free explicit subnets (this run: 10.254.96.0/28 and 10.254.96.16/28).

Local checks: `ruff check .` and `mypy src` pass. `tests/test_serve.py` checks that readiness is `not_ready` when the audit probe fails (bad audit URL) and when the runtime probe fails. `tests/test_launch_check.py` checks that a forced `BackupError`, or any other exception, still runs cleanup and writes the report. CI does not run the launch check because it needs Docker, a build-time network and a writable bind mount. The full suite is verified by CI on the pull request.

## Limitations

- **V15 remains blocked** until artifacts are approved and signed in a controlled build environment (ENG-026). This run used pinned digests and lockfiles on a developer machine.
- **S02b is proven for one engine.** The egress probe ran on Docker Desktop's Linux VM only. Linux hosts, other runtimes and host firewall interactions are not verified.
- **Interactive access is limited.** The app container has no published port, so the UI is reachable only from the host process.
- **The demo relay is a convenience, not a security boundary.** It is a single-destination relay inside the container; egress denial comes from the internal network.
- **Synthetic data only;** not a supported deployment. Python 3.13.9 was used on the host (the image uses 3.13.18). No independent review.
