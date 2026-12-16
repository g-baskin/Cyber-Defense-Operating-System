# ENG-026: release and assurance evidence (groundwork)

**Executed 2026-12-16 | Branch `feature/eng-026-release-assurance` | Result: tooling tested locally; the P1 release gate remains open. Not independently reviewed or accepted.**

Trace: ENG-026; REG-08 (S08a-d), REG-10 (S10a), REG-11 (S11a); TM-15. Maintainer authorized G3 synthetic work. No new dependencies: the scripts use the Python standard library; the tests use the already-locked `jsonschema`.

## What was built

- `scripts/build_sbom.py` produces `docs/assurance/sbom.cdx.json`, a CycloneDX 1.6 JSON SBOM built from `uv.lock` and `web/package-lock.json`. It has 300 components, 33 of them in runtime scope (30 Python, 3 npm).
  - Each component carries its purl, the registry URL and hashes from the lock (SHA-256 per Python sdist and wheel, npm SRI converted to hex), and its scope (runtime closure versus dev).
  - Licenses come only from the lock files. npm records them; `uv.lock` does not, so Python components carry `cdos:license = unknown (not recorded in uv.lock)`.
  - The output is deterministic: no timestamp, and a serial number derived from the content. `--check` detects a stale file.
  - The official schema is vendored in `schemas/cyclonedx/1.6/` from tag 1.6.2, commit `e833d732…`, under Apache-2.0, with per-file SHA-256 recorded in its README.
- `scripts/build_traceability.py` produces `TRACEABILITY.md` and `traceability.json` in `build/assurance/` (git-ignored) from the backlog task table, the requirement and REG matrices, the validation plan rows and every evidence manifest.
  - Status rules: `no_test`, `no_evidence`, `blocked`/`not_run`, `fail` (which dominates), `partial_pass_evidence` (a pass beside a blocked or not-run manifest, or planned sub-cases not covered by a pass) and `pass_evidence`.
  - No output says "verified". Gaps are listed explicitly and manifest paths are repository-relative.
  - **Not committed (PR #41 review decision).** Every package adds manifests, so a committed matrix would always be stale and would conflict between pull requests. The generator writes to `build/assurance/`; CI generates it per commit and uploads it in the `assurance-evidence-<sha>` artifact, which is the authoritative copy. The script exits 1 only on structural errors (a manifest naming a test outside the validation plan or an unknown ENG task) and 2 on unparseable inputs or invalid statuses; missing evidence is reported as a gap. The figures below are a snapshot at commit `42fe5dc`.
- `scripts/release_manifest.py` records the SHA-256 and size of the wheel, the sdist and each `web/dist` file, plus a tree digest. It also records the commit, the digests of the locks, SBOM and traceability files, and parsed `pip-audit`/`npm audit` counts; a scan that was not supplied shows as `not available`.
  - Signing is recorded as **planned**: GitHub artifact attestations (Sigstore-backed SLSA provenance) via `actions/attest-build-provenance`, verified with `gh attestation verify`.
  - It is not enabled because it needs `id-token: write` and `attestations: write`, which require maintainer approval and a release workflow separate from pull-request CI.
- `.github/workflows/ci.yml` has a new `assurance` job with read-only permissions and every action pinned by SHA (`upload-artifact` v7.0.2 is `cf430e03…`). It runs:
  1. the SBOM `--check` (freshness enforced: it changes only with the lock files) and traceability generation, which fails only on structural errors;
  2. `uv build`, then `npm ci` and the web build;
  3. `pip-audit` (already in the lock) and `npm audit --omit=dev`;
  4. the release manifest;
  5. an upload of the evidence as a 30-day artifact;
  6. a final step that fails the job if either scan reported findings.
- `docs/assurance/RISK-REVIEW.md` reviews TM-01 to TM-20 (9 critical, 11 high) with their owner roles and the generated evidence state. All are open; no waiver is recorded.

## Executed checks (local)

- `tests/test_release_assurance.py`: 19 passed at `42fe5dc`; 20 after the PR #41 review change (traceability generated, not committed).
  - SBOM: schema validity against the vendored schema, faithful hashes, purls and scopes, licenses never guessed, refusal of unhashed or unsupported entries, determinism and drift detection; the committed SBOM is current and valid.
  - Traceability: range and sub-case expansion, every status rule, gap detection, unknown references, invalid statuses, the never-"verified" check, determinism, out-dir output, structural-error exit codes, and no structural errors in the repository's own manifests.
  - Release manifest: hashes, determinism, scan parsing, tree digest, refusal of a missing sdist, a symlink or a missing input.
  - CI: a static workflow check for read-only permissions, SHA pins, no secrets and no `pull_request_target`.
- `ruff check .`: pass. `mypy src`: pass (150 files). `mypy --strict` on the three scripts: pass.
- A local trial of `uv build` plus `release_manifest.py` produced 5 hashed artifacts. The CI job itself has not run yet; hosted CI is authoritative.
- Python 3.13.9 is a local deviation from the pinned 3.13.18. Per instructions, the full pytest suite was left to CI.

## Manifests

| Manifest | Status | Scope |
| --- | --- | --- |
| `S08a-eng026-blocked` | blocked | SBOM, lock digests, SCA in CI done; secrets/SAST/license/container/IaC scans missing |
| `S08b-eng026-pass` | pass | Static workflow least-privilege check; repository settings not inspected |
| `S08c-eng026-blocked` | blocked | Artifact-to-commit trace done; independent test review and triage record missing |
| `S08d-eng026-not-run` | not_run | Signing/provenance planned only |
| `S10a-eng026-blocked` | blocked | Package register done; Python licenses unknown |
| `S11a-eng026-pass` | pass | Evidence mapped as untested vs tested, no automatic pass |

Traceability snapshot at commit `42fe5dc`: 33 requirements, of which 11 have pass evidence, 17 partial, 4 blocked and 1 with no evidence. There are 40 tests and 144 manifests; no test has failed.

## Release-gate open list (P1)

1. **S08 / TM-15:** secret scanning, SAST, license compliance, container and IaC scans; a recorded vulnerability triage; independent test review; signed provenance, which needs maintainer approval of the write permissions above.
2. **V15 / OPS-001 / TM-20:** a clean offline local demo from exact artifacts. Docker and Compose have never been executed locally.
3. **V14 / UI-001 / TM-13:** a real-browser and assistive-technology run.
4. **S10a:** a Python dependency license review, since `uv.lock` records no licenses; an image license register.
5. **No evidence:** V00 (design and dependency preflight) and A08 (AI framework mapping).
6. **Blocked:** AI-005 (V19/A04–A06), TEL-003 (V03), OPS-001 and UI-001.
7. **Partial:** most REG groups (S01–S12) still have blocked or uncovered sub-cases.
8. **Tasks without manifests:** ENG-002, ENG-025, ENG-032, ENG-038, ENG-040, ENG-041 and ENG-042.
9. **Ownership and review:** named accountable owners and an independent reviewer; independent review of every package. All 20 P1 risks remain open, and critical/high risks cannot be waived.

### Status at 2026-12-16 (pending merge)

Items 1 to 8 have new evidence in open pull requests #51 to #58 and branches
`feature/v14-browser-run` and `feature/v15-artifact-launch`; see the
[risk review update](../assurance/RISK-REVIEW.md#update-2026-12-16). Item 1 still needs the HIGH
image findings resolved, independent test review and signing; item 2 needs a signed artifact;
item 3 needs a screen reader run. Item 9 is unchanged. Decisions are listed in the
[maintainer sign-off packet](../assurance/MAINTAINER-SIGNOFF-PACKET.md).

## Limitations

- The SBOM records what the locks say. It does not inspect installed files and does not cover the Python interpreter, Node.js or container images.
- No dependency graph is emitted.
- The traceability matrix trusts manifest status fields and does not re-run tests.
- Nothing is signed. Digests identify bytes but do not prove who built them.
