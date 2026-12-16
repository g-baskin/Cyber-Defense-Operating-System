# ENG-018 sample-first format onboarding

**Executed 2026-12-16T03:45:20Z | Commit `9d17e2c` on `feature/eng-018-format-onboarding` | Result: bounded tested pass in a local workspace. Hosted CI is the authoritative run.**

Traceability: ENG-018; V03 (sample-first subset, blocked as a whole), S02a, S07b and S09a (onboarding subsets); fixture F09. Synthetic data only. The maintainer authorized G1-G3 synthetic work; independent review has not happened, and this is not acceptance.

## Implemented boundary

- `src/cdos/onboarding/` (stdlib parsing only, no new dependencies):
  - `classify_sample(bytes) -> ClassificationResult` scores JSON object, NDJSON, CSV (header row), RFC 5424 and RFC 3164 syslog, and key=value (quoted values) as the share of conforming non-blank records. Results are ranked candidates with confidence, examined/conforming/sniffed-failure counts and an example-free field inventory (names, primitive type counts, null/empty counts, max length).
  - Status is `classified` (top at least 0.8 and at least 0.2 ahead), `unknown` (`insufficient_evidence` or `ambiguous`, alternatives listed) or `rejected` with a stable `OnboardingErrorCode`.
  - Caps: 2 MiB, 1,000 lines, 8,192 characters per line, 50 fields per record, 200 distinct fields, nesting depth 8 (checked before parsing), 128-character field names. UTF-8 decoding is strict.
  - Inert handling: formula prefixes (= + - @), markup, control and bidi characters, BOM and unsafe field names are flagged by kind, count and first line. Values are never evaluated or copied into results; unsafe names are replaced by a hash.
  - JSON keys or strings with unpaired surrogates (from `\ud800`-style escapes) are refused as `invalid_unicode_escape`. RFC 5424 STRUCTURED-DATA is validated against the SD-ID, PARAM-NAME and quoted PARAM-VALUE grammar (escapes `\"`, `\\`, `\]`; `-` for nil). Any unexpected parser or internal fault becomes a `parser_error` rejection, so `classify_sample` does not raise.
  - `decide(...)` returns a typed `OnboardingDecision` (confirm, override or reject) with actor, reason and UTC time. Only human actors may decide, and overrides must target a format with conforming evidence.
- `fixtures/samples/f09/`: 6 positive and 7 negative samples with `manifest.json` (SHA-256 and expected result). Oversized, bad-UTF-8, too-many-lines and line-too-long cases are generated in memory.
- `tests/harness/scanner.py`: `csv`, `log` and `ndjson` were added to the file-name suffixes exempt from the domain check, so manifest file references are not read as host names.

## Executed checks

Python 3.13.9 (`UV_PYTHON=3.13.9`, deviation from pinned 3.13.18), `uv sync --frozen --all-groups`.

| Command | Result |
| --- | --- |
| `uv run --frozen ruff check .` | pass |
| `uv run --frozen mypy src` | pass (46 source files) |
| `uv run --frozen pytest -q tests/test_format_onboarding.py` | 102 passed |
| `uv run --frozen pytest -q` | 380 passed, 18 skipped (PostgreSQL integration URLs not configured) |

`ruff format --check .` reports three files outside this change (migration, provisioning script, integration test); they are untouched.

## Limitations

- The decision record is not persisted, authorized or audited (`persisted` and `audit_recorded` are always False); wiring to ENG-005 audit and the policy engine remains.
- No catalog-first path (ENG-011), vendor or event-family identification, or OCSF mapping. V03 as a whole is blocked on those.
- CSV records must be single physical lines; RFC 3164 timestamps stay unresolved strings (no year or zone); dotted JSON keys can collide with nested paths in the inventory.
- Thresholds and per-line caps are contract choices, not measured values. Not run against PostgreSQL or in hosted CI yet.
