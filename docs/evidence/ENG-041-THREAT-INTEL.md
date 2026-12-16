# ENG-041: synthetic threat-intelligence indicators and matched-indicator correlation

**Executed 2026-12-16 UTC | Branch `feature/eng-041-threat-intel` | Result: tested pass for the bounded scope below; full suite verified by CI. Not independently reviewed or accepted.**

Traceability: ENG-041, INT-001 (synthetic portion only), S01, S04; REG-01, REG-04. Builds on
ENG-008 (audit and evidence patterns) and the ENG-017 normalized OCSF fixture records. Synthetic
data only, original code, read-only API. Nothing here claims detection, compromise or compliance.

## What was built

- `src/cdos/intel/models.py`:
  - Indicator types are `ip`, `domain`, `sha256` and `url`. Values are limited to
    documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, and
    `.example` / `.test` names. URLs must be http(s) with no credentials; sha256 must be 64
    lowercase hex characters. Feed values must already be in canonical form.
  - Each indicator needs a source reference (name, reference, retrieval date). An unsourced
    indicator is rejected with `unsourced_indicator`.
  - Confidence runs from 0 to 100. Each indicator has `valid_from` / `valid_until`, and the
    window is at most 366 days.
- **Decay** is linear and uses exact integer arithmetic in whole microseconds, so it is
  deterministic and correct for sub-second windows:
  `floor(confidence * (valid_until - at) / (valid_until - valid_from))` while
  `valid_from <= at < valid_until`, and 0 outside that window. A non-positive window is
  rejected when the indicator is validated.
- `src/cdos/intel/feed.py` handles validation and review. A feed is sealed with a content
  digest; duplicates, forbidden wording and digest mismatch are rejected. A feed moves from
  `candidate` to `approved` or `rejected` in a new revision, and the reviewer must differ from
  the author (`self_review_denied`). Actors in the `agent:` namespace cannot review
  (`agent_review_denied`). Only approved feeds can be correlated or stored.
  - The review invariants are enforced at acceptance (`validate_feed`, so also `parse_feed`
    and `require_approved`), not only inside `approve()`. A decided review needs a reviewer
    and a `decided_at` timestamp, otherwise it fails with `review_incomplete`; a candidate
    carrying a decision is also rejected. A forged "approved" feed JSON is therefore rejected
    even if its digest is resealed.
- **Fixture:** `src/cdos/intel/data/cdos-synthetic-indicators-1.0.0.json` is a candidate
  feed with 7 indicators covering all four types, including one expired and one not-yet-valid
  indicator. Its author is `agent:eng041-builder`, so a human must approve it. SHA-256:
  `7cdef4caca287c1a8f3bdd2309920403cf780354d01e6c15364038d37d3f3423`.
- `src/cdos/intel/correlate.py` runs over normalized OCSF events and reports each
  (record, indicator type) pair as `matched`, `no_match` or `not_evaluated`:
  - A missing field, a quarantined record, a record without `metadata.original_event_uid`, or
    no active indicators of that type all give `not_evaluated` with a reason. None of them is
    ever reported as `no_match`.
  - Expired and not-yet-valid indicators are ignored.
  - A match has kind `matched_indicator` and carries the record ref, the feed and indicator
    ref, the field path, and the base and decayed confidence.
  - The wording guard rejects "compromis…", "confirmed" and "malicious activity detected" in
    summaries and indicator descriptions.
- **Persistence:** migration `20261216_0015` (down_revision `20261216_0014`, main's head
  after graph #44) adds `intel_indicator` and `intel_match`:
  - forced RLS, append-only triggers, and runtime grants for SELECT and INSERT only;
  - each stored indicator carries an `indicator_digest` (SHA-256 of its canonical content);
  - re-importing identical content is a no-op, while the same feed, version and indicator ID
    with different content is rejected with `indicator_conflict` and the whole import rolls
    back;
  - a composite same-tenant foreign key from each match to the stored indicator includes the
    digest, so a match pins the exact indicator content it was computed from;
  - database checks for a non-empty source, the confidence bounds and the validity window, plus
    a wording check on match summaries.
- **Service:** `src/cdos/intel/service.py` (`IntelService`) audits every mutation and
  read. Importing a feed needs an approved feed and the admin `create` grant; runtime workers
  are denied.
- **Policy:** new resource types `intel_indicator` and `intel_match`. Admins get all
  operations, analysts get list/read, and other roles get none.
- **API:** read-only `GET /api/v1/intel/indicators` (with a `type` filter),
  `/api/v1/intel/matches` and `/api/v1/intel/matches/{match_id}`. The tenant comes only from
  the principal, and another tenant's match returns the same 404 as a missing one. OpenAPI is
  regenerated: after rebasing on #42 there are 43 `/api/v1` paths (main's 40 plus 3).

## Tests and results

- `tests/test_intel.py` (unit, 29 tests). Each acceptance point is covered:
  - an unsourced indicator is rejected, both in validation and at parse;
  - an expired indicator is ignored;
  - a not-yet-valid indicator is ignored until its window opens;
  - wording and status tests;
  - a missing field gives `not_evaluated`;
  - plus value validation, decay, self/agent approval denial, and unapproved feed denial;
  - forged approved feed JSON (self, agent, missing reviewer or timestamp, decided candidate)
    rejected at parse and at correlation;
  - sub-second windows decaying in microseconds, and non-positive windows rejected;
  - matches pinning the indicator digest.
- `tests/test_intel_api.py` (unit, 6 tests): paging and filters, match get, cross-tenant 404,
  role denial, `invalid_filter`, a missing service (503), and no POST route.
- `tests/integration/test_intel_db.py` ran on PostgreSQL 16.16 (pinned digest) in my own
  container on a random port, removed by exact ID. Migrations ran from scratch through 0014 to
  0015 after the rebase. 1 passed. It covers:
  - import and its idempotency, worker and analyst denial, and correlation;
  - a conflicting re-import (same IDs, different content) rejected with nothing changed;
  - a match with a stale indicator digest rejected by the foreign key;
  - RLS isolation;
  - append-only UPDATE and DELETE rejected;
  - database rejection of an empty source, of verdict wording and of a cross-tenant orphan
    match;
  - API cross-tenant 404;
  - audit rows.

  This test exposed a gap: a NULL length let `{}` pass the source check. It was fixed with
  `coalesce`.
- Local run after the rebase:
  - `ruff check .` passes, `mypy src` passes (179 files) and `export_openapi.py --check`
    passes.
  - `tests/test_intel.py`, `tests/test_intel_api.py` and `tests/test_workspace_api.py`:
    77 passed.
  - **The full test suite was not run locally. It is verified by hosted CI on the PR, which is
    authoritative.**

## Limitations

- **STIX 2.1 import was skipped** to keep this PR bounded. It was optional. Only the packaged
  CDOS-format synthetic feed is supported.
- There is no API or job for importing feeds or running correlation. Both are service calls
  only, and reads are in-memory paging over the tenant's rows (fine for synthetic P1).
- Feed approval is recorded inside the feed revision. There is no persisted approval workflow,
  and the human/agent distinction relies on the `agent:` actor namespace convention.
- Matches are observations only: they are not findings or cases, and they carry no severity.
- Local Python is 3.13.9 (the pin is 3.13.18). Independent review has not happened.
