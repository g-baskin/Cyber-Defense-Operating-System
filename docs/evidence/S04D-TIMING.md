# S04d timing and clock skew (WP5)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** S04d, REG-04; ENG-006, ENG-014, ENG-021, ENG-005
**Status:** tested in bounded scope. Not independently reviewed or accepted.

## Defect found and fixed

The health evaluator measured freshness as `reference_time - last_seen`. A source time after the
window (a skewed or future source clock reported through `SourceTimes`) gave a negative age, so
the source was reported **not stale**. The fixture adapter filters rows to the window, so packaged
fixtures never hit this, but the evaluator accepted connector-reported source times without a
window check.

Fix: a `last_seen` outside the half-open assessment window now gives `stale = unknown` with reason
`last_seen_outside_window`. The evaluator version moved from `eng021-health-2` to
`eng021-health-3`. Package version 0.4.0 to 0.4.1.

## Tests (`tests/test_timing_s04d.py`, 16)

- Fixture source time: explicit UTC (`Z`, `+00:00`) parses; non-UTC offsets, naive times, epoch
  numbers, junk and null do not, so they are never assumed UTC. A future UTC time parses and is
  left to window filtering.
- Query time (`retrieved_at`, from the injected clock) is kept apart from source times; non-UTC
  and reversed source times are rejected.
- Health windows reject non-UTC bounds and a reference time before the window end.
- Receipt stamped before the event (skewed source) is counted in `receipt_before_event`, not
  hidden or treated as late.
- Freshness: last source time after the window, far in the future, before the window, or equal to
  the exclusive end gives `unknown`; inside the window it is still measured. The four
  out-of-window cases fail without the fix.

Audit time normalization to UTC and decision/outcome correlation (shared decision and request
IDs, identical event time) remain covered by `tests/test_audit.py`.

## Limitations

- No clock synchronization, NTP or regulatory chronology assurance is claimed.
- Synthetic fixtures and fixture adapter only; live connectors are out of P1 scope.
- Local Python 3.13.9 (pin 3.13.18); hosted CI is authoritative. Independent review outstanding.
