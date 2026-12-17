# S03b leak scan beyond fixtures (WP3)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** S03b, S12a, REG-03, REG-12, TM-07; ENG-009, ENG-016
**Status:** tested in bounded scope. Not independently reviewed or accepted.

## What was added

- `tests/integration/test_leak_scan_s03b.py` runs the ENG-016 two-tenant demo on PostgreSQL and
  scans every surface it produces with the ENG-009 scanner (`tests/harness/scanner.py`):
  - written report, export, summary and run-evidence files;
  - every row of `audit_event`, `job_run`, `evidence_record`, `finding`, `finding_status_event`,
    source, owner and approval tables (read as JSON through the admin role);
  - API error bodies and response headers for six probes carrying synthetic secret sentinels
    (bad bearer, raw `password=` header, sentinel cursor, sentinel path segment, sentinel
    `X-Request-ID`) and for an unhandled server fault whose message holds a credential URL;
  - job-contract rejection messages for sentinel job parameters;
  - captured CDOS log records, stdout and stderr (the console report).
- Every sentinel is first shown to be detectable by the scanner, and each surface is asserted
  non-empty, so the scan cannot pass vacuously. Exact sentinels and generated principal
  credentials are also checked by value.
- Addresses in generated outputs and rows must be documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).
- `.gitleaksignore` records two reviewed false positives by exact fingerprint (SHA-256 file
  digests in `schemas/ocsf/1.10.0/manifest.json` keyed by OCSF class file names).

## Results

| Check | Result |
| --- | --- |
| `tests/integration/test_leak_scan_s03b.py` (PostgreSQL 16.16) | 3 passed |
| `gitleaks git` 8.30.1, full history (340 commits), redacted | 4 raw hits, all the two reviewed false positives; 0 after `.gitleaksignore` |
| `gitleaks dir` 8.30.1, working tree, redacted | 2 raw hits, same false positives; 0 after `.gitleaksignore` |

## Limitations

- The test's own HTTP client (httpx) logs the URLs it sends, including sentinels; those records
  are client-side and excluded. Server-side CDOS logs are in scope.
- The domain heuristic is not applied to generated outputs, which are full of dotted record and
  field names; S12a covers it for fixtures.
- Hosted CI job logs are not scanned by this test. A CI gitleaks step is planned in WP4.
- Local Python 3.13.9 (pin 3.13.18); hosted CI is authoritative. Independent review outstanding.
