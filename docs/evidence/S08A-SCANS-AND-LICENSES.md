# S08a scans and S10a Python license register (WP4)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** S08a, S10a, S03b, REG-08, REG-10, TM-15; ENG-026
**Status:** scans run and recorded; S08a stays blocked on open container-image findings. Not
independently reviewed or accepted.

## What changed

- **License register.** `scripts/build_python_license_register.py` reads the license each
  installed distribution declares (`License-Expression`, then a one-line `License` field, then
  trove classifiers) from the locked environment and writes
  `docs/assurance/python-license-register.json`. It fails if an installed version differs from
  `uv.lock`; `--check` fails if the committed register is stale. CI runs `--check`.
- **SBOM.** `scripts/build_sbom.py` (tool version 1.1.0) takes Python licenses from the register
  only when name and version match the lock, records `cdos:license-source`, and refuses a stale
  register. Result: 87 of 88 Python packages now declare a license; `colorama` (Windows-only, not
  installed) stays `unknown`. Declared metadata is not a legal review.
- **CI `security-scans` job** (read-only token, actions pinned to immutable-release SHAs):
  gitleaks-action v3.0.0 running gitleaks 8.30.1 over history; trivy-action v0.36.0 running
  Trivy 0.77.0 over lock files and the Dockerfile, failing on HIGH/CRITICAL; Trivy image scan of
  the evaluation image, report-only, uploaded as an artifact.
- **SAST.** Ruff's `S` rules were already enabled and clean. Four suppressions in scripts gained
  their missing one-line reasons; every suppression is listed in the triage record.
- `.gitleaksignore` pins the two reviewed false positives by fingerprint.

## Results

See [vulnerability triage](../assurance/VULNERABILITY-TRIAGE.md): 0 findings in Python and npm
dependencies, lock files, Dockerfile, secrets and SAST; 40 HIGH/CRITICAL findings in the Debian 12
base image layer, none in the CDOS virtualenv.

## Third-party CI actions added

| Action | Pin | Release | License note |
| --- | --- | --- | --- |
| `gitleaks/gitleaks-action` | `e0c47f4f8be36e29cdc102c57e68cb5cbf0e8d1e` | v3.0.0, immutable, 2026-05-30 | Proprietary action license since v2 (free for personal accounts; organizations need a `GITLEAKS_LICENSE`). The gitleaks CLI itself is MIT. Used only in CI, not redistributed |
| `aquasecurity/trivy-action` | `ed142fd0673e97e23eac54620cfb913e5ce36c25` | v0.36.0, immutable, 2026-04-22 | Apache-2.0; nested `setup-trivy` and `actions/cache` are SHA-pinned upstream |

Trivy releases and actions were compromised in March 2026 (tags rewritten, malicious v0.69.4).
The pins here are later immutable releases resolved by commit SHA; Trivy is pinned to v0.77.0.

## Tests run

- `tests/test_release_assurance.py`: register precedence (6 cases), register `--check` against
  the locked env, SBOM takes licenses only from a matching register entry, stale register refused,
  committed SBOM consistent with the register, security-scan job read-only and gating.
- `build_sbom.py --check` and `build_python_license_register.py --check` pass.

## Limitations

- The new CI job has not run yet; local runs used the same tool versions. Hosted CI is
  authoritative.
- Container image findings need maintainer decisions R-1 and R-2 before S08a can pass.
- No license register for OS packages inside the image (S10a stays open for images).
- Local Python 3.13.9 (pin 3.13.18). Independent review outstanding.
