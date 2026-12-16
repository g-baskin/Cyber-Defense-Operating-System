# ENG-042 evidence: management metrics from recorded evidence (backend)

**Status:** bounded tested pass (local), backend only. Independent review is still outstanding, so this is not acceptance. Roadmap update pending batch checkpoint; ROADMAP.md is not changed by this PR.
**Gate:** G3-ext synthetic work, authorized by the maintainer. **Trace:** ENG-042; UI-002 (metrics API portion; UI-002 is a deferred P2 requirement with no validation-plan test ID yet, so no V-test is claimed); S01 (cross-tenant), S12 (authorization and clearance identical to the underlying reads). Depends on ENG-015, ENG-021/023d, ENG-036 and ENG-038.

**Follow-up:** the Management screen in `web/` is not part of this PR. It goes to the UI worker and should call the per-area routes so each area shows its own denial or unknowns.

## What is implemented

`src/cdos/metrics/compute.py` (`eng042-metrics-1`) is pure and deterministic, with no I/O or wall clock. Inputs are one server-configured `MetricsInputs` record per tenant and window:

- the sealed ENG-038 per-technique view;
- sealed ENG-014/021 health evidence (`assessment_output`);
- ENG-015 finding views (content-addressed findings with their status events);
- ENG-036 case states;
- the eligible source IDs, or `None` when the inventory is incomplete.

Every record must belong to the tenant, including each nested finding event and each case link, alert, timeline event, verdict, review and answer (`input_cross_tenant` otherwise).

Each output carries the following:
- **Ratios:** numerator, denominator, unknown and excluded counts, the window and the digests of the input records. The denominator is `None` with a reason whenever the population is not known, and only then. A percentage appears only over a known, nonzero denominator.
- **Durations:** sample count, lower median and maximum in whole seconds.
- **Distributions:** counts per state.
- **Summary:** sealed with a digest over the whole output.

| Area | Metrics | Unknown reasons |
| --- | --- | --- |
| ATT&CK telemetry | telemetry-adequate of mapped current techniques, overall and per tactic; established assurance of mapped; techniques by telemetry and mapping state | `inventory_partial`, `technique_telemetry_unknown` |
| Source health | per assessment window: eligible sources observed and adequate (latest seal per source and window) | `inventory_partial`, `withheld_above_clearance`, `eligible_source_not_assessed`, `observed_state_unknown` / `adequate_state_unknown` |
| Remediation | open findings with an assigned owner; findings by status; open findings by severity and owner state; time to verified remediation | `owner_state_unknown` |
| Cases | cases closed of cases opened in the window; closed cases with a confirmed verdict; time to conclusion; cases by status; closure outcomes (`no_confirmed_verdict` when none was confirmed) | none: the opened population is the recorded cases |

Statuses are folded as of the window end. Later events and records are ignored, and an area with no recorded input reports `no_recorded_evidence` with a reason instead of zeros. A health record that fails sealed-evidence verification fails the computation closed.

### API

These are read-only GET routes, all audited:
- `/api/v1/metrics/summary`
- `/api/v1/metrics/attack-telemetry`
- `/api/v1/metrics/source-health`
- `/api/v1/metrics/remediation`
- `/api/v1/metrics/cases`

Each area is authorized and audited exactly as the data it summarizes:

| Area | Resource / operation | Same as |
| --- | --- | --- |
| ATT&CK telemetry | `assessment` / read | `/api/v1/coverage` |
| Source health | `evidence` / list, plus the caller's evidence clearance | `/api/v1/health/sources` |
| Remediation | `finding` / list | `/api/v1/findings` |
| Cases | `case` / read | `GET /api/v1/cases` (ENG-036b list) |

- **Summary route.** It performs the four area reads in order and stops at the first denial, so only a principal allowed every area gets a summary.
- **Clearance.** Records above the caller's clearance are withheld and counted, never used.
- **Finding digests.** They cover finding content and the status path but not actors or notes, so finding redaction does not change results.
- **Tenant scope.** The tenant comes only from the principal. Another tenant's inputs, or a reader returning them, answer the same `not_found` as none.
- **OpenAPI.** `docs/api/openapi-v1.json` is regenerated. The workspace route count is 48: main's 43 plus 5, printed from the generated OpenAPI.

There is no migration, persistence, web or dependency change.

## Tests (executed)

`tests/test_metrics.py` has 33 tests, with hand-derived oracles from the synthetic records it authors:

- **ATT&CK telemetry.** Adequate of mapped is 18/37 (48.65), assurance is 0/37, and per-tactic counts match the view. A partial inventory gives `inventory_partial`, and missing cloud telemetry gives `technique_telemetry_unknown`.
- **Source health.**
  - Window 12:00: observed is 1 with an unknown denominator (1 unknown), and adequate is 1 with an unknown denominator (2 unknown).
  - Window 13:00: observed is 3/3 and adequate is 2/3; the later clean seal replaces the earlier F05 seal.
  - Analyst clearance withholds the confidential record: 2 with an unknown denominator, `withheld_above_clearance`. With no clearance everything is withheld.
  - Only a withheld *eligible* source makes the denominator unknown. One clean eligible source plus one confidential non-eligible source gives 1/1 for an analyst, and the withheld record is still counted in the area total (Codex P2 on #48).
  - Partial and wider inventories give their reasons, and a tampered record raises.
- **Remediation.**
  - Assigned owner is 1/2 (50.00).
  - Status counts: open 2, resolved 1, accepted risk 1.
  - Open by severity: high 1, low 1.
  - Time to verified remediation: one sample of 7200 s.
  - Excluded: a finding recorded after the window, and a resolution after the window end.
  - An unknown owner gives `owner_state_unknown`.
  - Redacting actors leaves results unchanged.
- **Cases.**
  - Closed of opened is 3/5 (60.00), and confirmed verdicts are 1/3 (33.33).
  - Time to conclusion: median 7200 s, maximum 21600 s.
  - Cases by status: closed 3, investigating 1, open 1.
  - Outcomes: true positive 1, no confirmed verdict 2.
  - A case opened before the window and a closure after it are handled.
- **Summary.**
  - Empty inputs give `no_recorded_evidence` in every area.
  - Recomputation, and reordering every input, give an identical digest; removing a record changes it.
  - Metric models reject a hidden unknown or a percentage over an unknown denominator.
  - Mixed-tenant inputs are rejected, including a foreign timeline event, verdict or review nested in a case (Codex P1 on #48). The wording guard passes, and the window is bounded and UTC.
- **API.**
  - For six principals each area's 200 or 403 equals the policy decision for the underlying resource and operation. Coverage and health-source responses also match the real underlying routes; the finding and case lists need database-backed services, so those areas are compared with the policy decision only.
  - The summary audits all four reads in order, and a runtime worker's summary stops at the evidence denial.
  - Analyst and admin clearance differ as expected.
  - Cross-tenant requests get the same 404 as an empty store or a leaky store.
  - Unconfigured gives 503, anonymous gives 401, and an invalid record is an audited `operation_failed`.

Local runs (macOS, Python 3.13.9; this deviates from the pinned 3.13.18):

- `ruff check .`: pass.
- `ruff format --check` on the changed files: pass.
- `mypy src`: pass, 172 files.
- After rebasing onto #42, #46 and #47: `ruff check .` pass, `mypy src` pass (183 files), OpenAPI check pass; the case area now uses `case`/read to match the merged case list; `pytest tests/test_metrics.py tests/test_workspace_api.py tests/test_repository_artifacts.py`: 74 passed.
- After the Codex P1/P2 fixes on #48: `ruff check .` pass, `mypy src` pass (183 files), `pytest tests/test_metrics.py`: 33 passed.
- The OpenAPI check passes.
- `pytest tests/test_metrics.py tests/test_workspace_api.py tests/test_findings_health_api.py tests/test_repository_artifacts.py tests/test_release_assurance.py`: 110 passed.
- **Full suite verified by CI:** the full suite is not run locally. Hosted CI on the PR runs it and is authoritative.

## Limitations

- Backend only. The Management screen is a follow-up.
- UI-002 has no validation-plan test or acceptance plan, so these results support S01 and S12 only. "Coverage by risk" from UI-002 is not implemented.
- Inputs are server-configured in memory with a fixed window. There is no persistence, scheduled recomputation or query-selected window.
- Case metrics use the same `case`/read decision as `GET /api/v1/cases`, so a runtime worker (case read) gets case metrics, as it gets the case list.
- Trends are series of per-window values with no direction or forecast. Counts describe recorded synthetic evidence, not risk or control effectiveness.
- No independent review has been done. Hosted CI is the authoritative run.
