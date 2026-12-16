# Runtime base moved to Debian 13 (S08a remediation R-1/R-2)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** S08a, REG-08, TM-15; ENG-025B, ENG-026; V15 (local subset)
**Status:** tested locally. S08a stays blocked on remaining HIGH findings. Not independently
reviewed.

## Change

- Build and runtime stages use `python:3.13.18-slim-trixie@sha256:168d3a5d…e82a7`
  (maintainer decision 2026-12-16). The Node and uv build stages are unchanged.
- The runtime stage removes the unused system `pip` and the `ensurepip` bundled wheels; the app
  runs from `/app/.venv`.
- Version 0.4.0 to 0.4.1.

## Trivy 0.77.0 image scan, HIGH and CRITICAL

| Image | CRITICAL | HIGH | Distinct CVEs | With a Debian fix | System Python |
| --- | --- | --- | --- | --- | --- |
| Bookworm base (before) | 2 | 38 | 24 | 18 findings | 5 findings |
| Trixie base (after) | 0 | 60 | 18 | 11 findings | 0 |

The HIGH count rose because four new util-linux CVEs (no Debian fix yet) each hit nine binary
packages. Both CRITICAL findings and all system-Python findings are gone. The 11 findings with a
fix (glibc, OpenSSL, zstd, shadow) are in packages newer than the pinned base digest; they clear
when the official image is rebuilt or with an upgrade layer (not chosen). The CDOS virtualenv
has no findings.

## Launch check

`scripts/launch_check.py` (ENG-025B) passed on the trixie image: build, migrate, app start,
egress probe (denied), demo, restart, backup and restore with audit and evidence seals verified,
teardown. Report: `evidence/launch/trixie-launch-check-20261216.json` (no credentials or URLs;
gitleaks clean). The first attempt failed only at teardown because an extra local scan tag
referenced the same image; it was removed and the check re-run.

## Limitations

- Local run on macOS Docker 29.10.1 with host Python 3.13.9; hosted CI is authoritative.
- Not a signed-artifact launch (S08d) and not independently reviewed.
- HIGH findings without a Debian fix remain; S08a stays blocked until they are fixed or the
  base changes again.
