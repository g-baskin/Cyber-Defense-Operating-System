# Maintainer sign-off packet: ENG-001 and G1 to G3 (P1 synthetic)

**Prepared 2026-12-16 by the coding agent for the maintainer. Status: awaiting decisions.** This
packet asks for decisions; it records none. Nothing here marks a gate passed or accepted, and the
agent cannot satisfy the independent review in [G0 record section 7](../G0-READINESS.md).

## Evidence as it stands

- `main` at `52421d3` (v0.4.0). Open pull requests carry the 2026-12-16 work; none is merged yet:
  #51 evidence reconciliation (WP1), #52 V19 capability audit (WP2), #53 S03b leak scan (WP3),
  #54 CI secret/SAST/container scans and Python license register (WP4), #55 S04d timing (WP5),
  #56 Debian 13 base image, #57 V03 catalog-first onboarding (WP6), #58 V17 AI framework
  catalogs (WP7), #59 V14 keyboard browser run (WP8), #60 V15 artifact launch (WP9) and
  #61 these gate records (WP10).
- Versions overlap across PRs (0.4.1 and 0.5.0); they must be renumbered as PRs merge.
- All 20 P1 risks remain open. See the [risk review update](RISK-REVIEW.md#update-2026-12-16).

## Decisions only the maintainer can make

| # | Decision | Unblocks | Agent recommendation | Decision and date |
| --- | --- | --- | --- | --- |
| 1 | Name accountable owners for each risk-owner role (identity, API, DB, worker, connector, catalog, platform, audit, evidence, records, release, operations, UI, telemetry) | ENG-001, G0-11, every risk row | Name a person per role, even if one person holds several | |
| 2 | Approve or return the proposed ADRs in [ARCHITECTURE.md](../ARCHITECTURE.md) | ENG-001, V00 | Approve the recorded direction or list changes | |
| 3 | Confirm source permissions for imported external content: MITRE ATT&CK, OCSF, NIST CSF/800-53, NIST AI RMF 1.0 and AI 600-1 identifiers ([DEPENDENCY-BASELINE.md](../DEPENDENCY-BASELINE.md)) | ENG-001, S10a, V17 | Confirm; all are pinned with recorded terms | |
| 4 | Change the G0 result from conditional go only after 1 to 3 | G0 | Hold until 1 to 3 are recorded | |
| 5 | Appoint an independent reviewer (not the maintainer and not an AI) for every package and for the ENG-005 SECURITY DEFINER functions | G1, G2, G3 acceptance | Appoint before merging further feature work | |
| 6 | Approve a separate signed-release workflow with `id-token: write` and `attestations: write`, limited to tagged releases | S08d, V15 | Approve; keep other workflows read-only | |
| 7 | Assign a human tester for a screen reader run (VoiceOver or NVDA) of the workspace | V14 | Assign; the keyboard-only browser run already passes | |
| 8 | Merge order for the open PRs and the version each gets | All of the above | #51 first (adds `supersedes`), then #52 to #58, then WP8 to WP10 | |
| 9 | G1, G2 and G3 acceptance | P1 release | Decide only after 5 reports; not before | |

Already decided on 2026-12-16: CI scanners added (gitleaks and Trivy, SHA-pinned); runtime image
moved to Debian 13; the 11 HIGH image findings that have a Debian fix wait for the next official
image rebuild rather than an in-image upgrade layer.

## What still blocks each gate after the decisions above

| Gate | Blocking items that need more than a signature |
| --- | --- |
| G1 | Independent review; S08a while HIGH image findings remain; S08c independent test review |
| G2 | Independent review; mapping and catalog content stay candidates until reviewed |
| G3 | Independent review; V14 screen reader run and reserved views (source health, coverage, findings); V15 signed artifact (S08d) |
