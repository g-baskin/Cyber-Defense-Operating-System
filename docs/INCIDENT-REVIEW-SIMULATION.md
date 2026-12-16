# Incident review simulation (synthetic tabletop, ENG-025)

**Type:** tabletop over synthetic data. The demo signals below match the containerized run recorded in `evidence/launch/eng025b-demo-summary.txt` (ENG-025B). No real incident, no real people, customers or regulators, and no notification deadlines are involved. It exercises the [runbook](RUNBOOK.md) incident steps and the evidence, audit, findings, hold and backup capabilities. It is not a regulated incident-response exercise, and no notification obligation is asserted.

## Scenario

| Field | Synthetic value |
|---|---|
| Tenants | Synthetic tenants A and B from the ENG-009 harness |
| Trigger | During the ENG-016 demo run, tenant A's throttled fixture source (`edge-fw-02`) fails twice and stops at the retry cap (`retry_limit_reached`, result `unavailable/throttled`), and a `source_observation_unknown` finding is raised. At the same time, `/metrics` shows `cdos_http_requests_total{status="5xx"}` rising on one route. |
| Hypothesis under test | A synthetic runtime-worker credential for tenant A was exposed in a shared shell history. |
| Out of scope | Live sources, external notification, model use, production data |

## Timeline (exercise time T)

| Time | Signal or action | Source | Runbook step |
|---|---|---|---|
| T+0 | Readiness stays `ready`; 5xx rises on one route template; queue depth 1 queued, 0 running | `/metrics` | Detect |
| T+2 | The demo summary shows the throttled source's job failing twice and stopping at the retry cap (not a success) | Demo summary, `job_run` | Detect |
| T+5 | Findings list `source_observation_unknown` (medium) for the throttled source, plus `coverage_gap`, `field_required_missing`, `time_quality_defect` and `ownership_unassigned` for tenant A | ENG-015 findings | Detect |
| T+8 | Stop the app. Revoke the worker's development session. Rotate `cdos_runtime` by rerunning `provision_database.py` with a new value | Section 7 | Contain |
| T+10 | `backup` creates a dump and manifest; `verify` reports `audit_digests_verified: true` and `evidence_seals_verified: true` | `scripts/backup_restore.py` | Preserve |
| T+12 | A records custodian places an item hold (`investigation`, matter `tabletop-001`) on the tenant A assessment and report evidence | ENG-024 | Preserve |
| T+15 | Admin audit query for tenant A over the window: every decision has an outcome; all denials carry fixed reasons (for example `cross_tenant_scope` from the demo's isolation probe); no successful operation exists for the suspect worker after revocation | `audit_event` | Investigate |
| T+20 | Tenant B's audit shows only its own rows (RLS); the cross-tenant export probe was denied | `audit_event`, demo | Investigate |
| T+25 | The data is not suspect, so no restore is run. A restore drill into a fresh database is run separately (backup, teardown, restore, verify) | Integration test | Recover |
| T+30 | Readiness is `ready` after restart; the demo re-run reproduces the same deterministic summary | Health, demo | Recover |

## Review questions and answers (synthetic)

1. **Was any sensitive operation completed without audit?** No. The services refuse or roll back when audit is unavailable (ENG-005/024 tests), and every decision in the window has an outcome.
2. **Could the throttled source be mistaken for "no activity"?** No. It is reported as unavailable (throttled) after the capped retry, with a `source_observation_unknown` finding, not as verified zero.
3. **Did containment depend on a model?** No. Session revocation, role rotation and holds are deterministic and performed by humans.
4. **Was evidence preserved before change?** Yes. A checksummed backup was taken and verified, a hold was placed, and audit is append-only.
5. **What remains weak?**
   - metrics rely on loopback only;
   - backups are unencrypted and on-host only;
   - container egress denial is not proven by a runtime probe;
   - there is no alert routing;
   - no RTO/RPO has been measured.

## Actions (tracked as limitations, not done here)

- Add authenticated, role-scoped metrics before any non-loopback exposure.
- Add a runtime egress probe test for the `app` container (a DNS or TCP attempt must fail).
- Add backup encryption and off-host copy, but only with an approved key-management design.
- Run a measured restore exercise for a real scope before claiming any RTO or RPO.
