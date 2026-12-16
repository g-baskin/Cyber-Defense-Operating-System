# V19 capability-decision audit (WP2)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** V19, AI-005, S04a/S04c, A04-A06; ENG-005, ENG-033, ENG-034, ENG-035, ENG-030
**Status:** tested in bounded scope. Not independently reviewed or accepted.

## What changed

- `cdos.agents.check.check_tool_use` is unchanged and stays pure. `CapabilityReason` moved to
  `cdos.agents.reasons` (re-exported from `check`) so the audit envelope can accept its values
  without an import cycle.
- New `cdos.agents.audited.AuditedCapabilityChecker`: bound to one server-derived principal, it
  has the same call signature as `check_tool_use` and appends one ENG-005 `AuditRecord` per
  decision (phase `decision`, operation `tool_execute`, reason = the capability reason,
  `decision_id` = first 128 bits of the deterministic capability decision ID).
- `evaluate_scenarios` (ENG-030) and the workflow `dry_run` planner (ENG-035) accept an optional
  `check` argument. The default is the pure function, so existing offline tests are unchanged;
  service paths pass the audited checker.

## Failure semantics

| Case | Result | Audit record |
| --- | --- | --- |
| Allowed | Returned only after a durable append | `allowed`, `allowed_contract_only` |
| Denied by policy | Denied decision | `denied`, capability reason |
| Request for another tenant | Denied before the registry is read | `denied`, `cross_tenant_denied`, resource `redacted`, caller's tenant |
| Identity revoked, expired or validator missing | `CapabilityIdentityDenied` | `denied`, identity reason (best effort) |
| Audit outage on an allowed decision | `CapabilityAuditUnavailable`, nothing allowed, degraded flag | none |
| Audit outage on a denial | Still denied, degraded flag | none |

The envelope carries identifiers and a fixed reason only. Tool arguments, definition text and
fixture content never reach it; a hostile agent description gives the same decisions and audit
reasons as a plain one.

## Tests run

- `tests/test_capability_audit.py` (14): allowed, three denials, cross-tenant without registry
  access, audit outage (allow fails closed, deny stays deny), revoked identity and missing
  validator (also under outage), revoked session, injection text inert, reason set coverage,
  scenario chain identical with and without audit (one record per tool scenario, IDs correlate),
  scenario run fails closed on outage, workflow dry run identical with audit.
- `tests/integration/test_capability_audit_db.py` (2, PostgreSQL 16.16): rows land in
  `audit_event` through `cdos_audit_append`; a runtime-role appender fails closed and writes
  nothing.
- Full local suite with PostgreSQL: see the manifest for counts.

## Limitations

- Memory-write decisions in the ENG-030 scenario evaluator (`check_memory_write`) are still
  recorded only in the hash-chained evidence, not through the audit service, so
  `V19-eng030-blocked` stays active. The ENG-037 context-memory service already audits real
  memory writes.
- No API route runs scenarios or plans for a live principal yet; the audited path is exercised by
  tests.
- Local Python 3.13.9, not the 3.13.18 pin; hosted CI is authoritative. Independent review is
  outstanding.
