# V15 launch from a saved image artifact (WP9)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** V15, OPS-001; S02b; ENG-025, ENG-026
**Status:** launch rehearsal passes. V15 stays **blocked** until the artifact is approved and
signed in a controlled build (S08d). Not independently reviewed.

## What changed

`scripts/launch_check.py` gains an artifact mode. `--image-archive` with `--image-id` replaces the
build step: it loads a `docker save` archive, requires the loaded image ID to equal the expected ID,
and never rebuilds. It refuses to start when that image already exists locally, so a pass proves
the archive and not a cached build. Every other step (provision, migrate, egress probe, demo,
restart, backup and restore, teardown) is unchanged.

## Run

```bash
docker build -q -t cdos-artifact:0.4.0 .
docker save -o /tmp/v15/cdos-artifact-0.4.0.tar cdos-artifact:0.4.0
docker image rm cdos-artifact:0.4.0          # so the launch must load the archive
UV_PYTHON=3.13.9 uv run --frozen python scripts/launch_check.py --output /tmp/v15/out \
  --image-archive /tmp/v15/cdos-artifact-0.4.0.tar --image-id sha256:a83b8470...f8a0
```

| Item | Value |
| --- | --- |
| Archive SHA-256 | `3af828cb56d505465ee25e431d5248dab4d64a603781d6cc707190106e9028da` (216 MB, kept outside the repository) |
| Image ID | `sha256:a83b8470d7fe84e2fc8d1bccf23564aa20116de59f55e4ceef6858f79e80f8a0`, matched, not rebuilt |
| App container | user 10001, read-only root, all capabilities dropped, internal network only, no published port; ready in 11.1 s |
| Egress | public TCP (1.1.1.1:443, 8.8.8.8:53) and DNS (example.com, pypi.org) fail; internal PostgreSQL works |
| Demo | exit 0 in the container: 3 jobs, 7 evidence records, 4 findings, 123 audit events, two tenant reports and exports |
| Restart | data kept, ready in 11.5 s |
| Backup and restore | seals and audit digests verified; migration head `20261216_0016` |
| Teardown | no container, volume or network left; image removed by ID |

Report: `evidence/launch/v15-artifact-launch-20261216.json`.

A second run with a wrong expected ID failed at load with "loaded image ID does not match the
expected image ID", removed the loaded image and started nothing
(`evidence/launch/v15-artifact-wrong-id-20261216.json`).

## Tests

`tests/test_launch_check.py` adds 14 cases: `docker load` output must name exactly one image,
archive and ID must be given together with a valid ID and an existing file, a matching load never
builds and drops the archive's own tag, a mismatched load fails and is cleaned up, and an image
already present locally is refused before loading.

## Still blocked

- The archive is unsigned and was built on a developer machine; approval and signing need the
  S08d release workflow (maintainer decision on `id-token` and `attestations` permissions).
- The build itself needs network access for base images and packages; only the runtime is offline.
- Not in CI (needs Docker). Local Python 3.13.9. Independent review outstanding.
