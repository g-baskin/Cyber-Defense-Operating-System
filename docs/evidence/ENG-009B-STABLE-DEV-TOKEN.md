# ENG-009b: Stable local development token for browser review

**Executed 2026-12-16 | Branch `feature/stable-dev-token` | Version 0.5.1 → 0.6.0 | Result: tested pass locally for the bounded scope below. Not independently reviewed or accepted.**

Trace: ENG-009 (synthetic harness), POL-01 (development credentials per installation), S01, UI-001 / V14 (review tooling only). Synthetic data only. No new dependencies.

## What changed

- `scripts/v14_browser_harness.py --database --token-file PATH` gives the tenant A analyst (`a.analyst`) one development credential that survives restarts:
  - actor `442e1714-2861-5c1e-a4bf-3a79ea8cf400`
  - tenant `00000000-0000-4000-8000-00000000000a`
  - role analyst
- On first use the harness generates `cdos-dev-` plus 32 random bytes (URL-safe) with `secrets`, then writes the file with `O_EXCL`, mode 0600, in a 0700 directory. Later runs reuse it.
- The harness refuses the file if it is:
  - inside the repository
  - not a regular file owned by the current user
  - readable by group or others
  - not a well-formed credential

  Error messages never echo the file content, and the credential is never printed or logged.
- Every other synthetic principal still gets a fresh per-run credential. `--token-file` is refused outside `--database` mode, and without the flag behaviour is unchanged.
- `tests/harness.build_harness` passes an optional `credential_factory` through to `build_identity_harness`. The default is unchanged.
- RUNBOOK §7 documents use and rotation: delete the file and restart.

## Executed checks (local, macOS, Python 3.13.9 venv, PostgreSQL 16.16 pinned digest via `compose.yaml` on a loopback port)

| Check | Result |
|---|---|
| `ruff check .` | pass |
| `ruff format --check` on changed Python files | pass |
| `mypy src tests/harness tests/test_v14_browser_harness.py` | pass (196 files) |
| `pytest` (full suite, PostgreSQL integration enabled, `web/dist` built) | 1699 passed, 1 failed, 1 skipped |
| `pytest tests/test_operability.py` with `web/dist` absent | 14 passed |
| `scripts/build_sbom.py --check`, `scripts/export_openapi.py --check` after regeneration | pass |

The one failure, `test_metrics_are_loopback_only_and_bounded`, predates this change. It fails on `main` too whenever `web/dist` is built locally, because the SPA fallback answers the unmatched path. It passes without the build, as in CI. It is not addressed here.

Real run: the harness was started with `--token-file ~/.config/cdos/dev-token`, which was created as 0600 in a 0700 directory. Headless Chrome signed in with the file's credential and showed actor `…8cf400` on tenant `…000a` at 1280px and 390px. After a restart, the same credential signed in again. `b.analyst` received a different credential. Screenshots are local only and not committed.

New tests in `tests/test_v14_browser_harness.py`:
- created once, 0600 file in a 0700 directory, reused on the next call
- loose permissions refused
- malformed content refused without echoing it
- path inside the repository refused and nothing written
- `--token-file` without `--database` refused and no file created
- across two harness rebuilds the same token authenticates `a.analyst` as the actor and tenant above, and is not issued to `b.analyst`

## Security review (author self-review, not independent)

- **Scope:** one synthetic analyst in tenant A on a loopback-only harness against a disposable test database. Database URLs must already be loopback. Development identity is evaluation-mode only and refused in production (POL-01).
- **Risk:** a long-lived credential on disk. It is mitigated by 0600 and ownership checks, a location outside the repo, and the existing `cdos-dev-` secret scanner pattern (`tests/harness/scanner.py`). It grants no admin role and no tenant B access.
- **Findings:** none medium or higher.

## Limitations

- The analyst session is bounded by the harness's fixed reference clock, not wall time. It is valid whenever the harness runs.
- One principal only. Admin or tenant B review still uses per-run credentials from `--state-out`.
