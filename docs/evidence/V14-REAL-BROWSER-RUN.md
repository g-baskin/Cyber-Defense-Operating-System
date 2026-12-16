# V14 real-browser keyboard run (WP8)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** V14, UI-001; S01, S12; ENG-023
**Status:** real-browser keyboard scope passes. V14 stays **blocked** on the assistive-technology
(screen reader) run and on reserved views. Not independently reviewed.

## How it ran

- `scripts/v14_browser_harness.py` serves the built `web/dist` on 127.0.0.1 in two modes:
  - **database:** the ENG-023a PostgreSQL world (real source inventory, evidence, job and
    persisted audit services) on a disposable loopback PostgreSQL 16.16 container. Tenant A has two
    sources, tenant B one; each has a job and a sealed evidence record.
  - **stub:** the in-memory principals and stubs from `tests/test_workspace_api.py`.
  Synthetic credentials go to a 0600 state file outside the repository and never into evidence.
- `scripts/v14_keyboard_run.mjs` drives headless Google Chrome 159.0.8154.59 over the DevTools protocol using
  only key events (Tab, Shift+Tab, Enter, typed text). It adds no dependencies; Node 22 has a
  built-in WebSocket.

```bash
npm --prefix web ci && npm --prefix web run build
uv run --frozen python scripts/v14_browser_harness.py --database --port 8766 --state-out /tmp/v14/db.json
node scripts/v14_keyboard_run.mjs "<chrome>" http://127.0.0.1:8766/ /tmp/v14/out /tmp/v14/db.json
```

## Results

| Check | Database (21/21) | Stub (19/19) |
| --- | --- | --- |
| Sign in by keyboard: Tab to labelled token field, type, Tab to Sign in, Enter (both tenants) | pass | pass |
| Skip link first; every shell focus stop named and with visible focus (23 stops) | pass | pass |
| Every input, select and button in 10 views has an accessible name | pass | pass |
| Side navigation reached and followed by keyboard | pass | pass |
| Compliance controls: Next page then Previous page by keyboard (captions page 2, then 1) | pass | pass |
| Hostile agent description shows as text; one script element; no dialog | pass | pass |
| Tenant B evidence ID in URL as tenant A: "Not found", no content | pass | pass |
| Own job by URL readable; script and traversal IDs refused as invalid | pass | pass |
| Own evidence shown redacted (hashed IP and dropped user absent) | pass | n/a |
| Sources list: tenant A sees 2 rows, tenant B sees 1 | pass | n/a |
| Tenant A job ID in URL as tenant B: "Not found" | pass | pass |
| Reload drops the in-memory token | pass | pass |
| Every request stays on the app origin | pass | pass |

Database run audit (`audit-summary.json`): 50 audit rows from the browser session, including the two
cross-tenant denials (`evidence_not_found`, `job_not_found` with redacted resource type).

Artifacts: `evidence/v14/20261216/{database,stub}/` (screenshots and `v14-keyboard-run.json`).

## Still blocked

- **Screen reader run:** needs a human tester with VoiceOver or NVDA.
- **Reserved views:** source health, coverage and findings show "not available"; V14's
  field-health, expected-observed and status views can't be exercised in the UI yet.
- Headless Chrome only; no Firefox or Safari. Contrast is not tool-measured.
- In stub mode, Sources has no inventory service and shows `service_unavailable`.
- Local Python 3.13.9; hosted CI does not run the browser check.
