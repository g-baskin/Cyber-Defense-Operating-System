# V17 AI framework identifier catalogs (WP7, G0-07)

**Date:** 2026-12-16
**Base commit:** `52421d3`
**Traceability:** V17, AI-002, REG-10, S10a; ENG-029, ENG-039; G0-07
**Status:** tested in bounded scope. Not independently reviewed or accepted.

## What changed

- `scripts/ai_framework_import.py` reads the official NIST PDFs only after checking each one's
  pinned size and SHA-256, then extracts identifiers from `pdftotext -layout` output with a fixed
  pattern. It checks that numbering has no gaps and that every AI 600-1 action names an AI RMF 1.0
  subcategory. No titles, outcomes or suggested-action text are kept.
- Packaged catalog `src/cdos/ai_assurance/data/ai-framework-identifiers-1.0.0.json` (SHA-256
  pinned in code):

| Framework | Source | Identifiers |
| --- | --- | --- |
| NIST AI RMF 1.0 (NIST AI 100-1, January 2023) | `nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf`, SHA-256 `7576edb5…89f1` | 72 subcategories: GOVERN 19, MAP 18, MEASURE 22, MANAGE 13 |
| NIST AI 600-1 (July 2024) | `nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf`, SHA-256 `6e73620a…9b6a` | 213 suggested actions across 49 subcategories |

- The official AI 600-1 PDF prints one ID as `GV4.3--001`; it is recorded as a reviewed
  normalization to `GV-4.3-001` (the series runs 001 to 003).
- Mapping validation now refuses an identifier that matches a framework's pattern but is not in
  its pinned catalog (`identifier_not_in_catalog`). Catalogs must match the register's edition,
  apply only to final, metadata-only frameworks, come from an https NIST host, and carry no
  extra fields. The existing candidate mapping uses only published identifiers.
- Terms: US government works, not subject to copyright in the US (17 U.S.C. 105). Identifiers
  only; nothing is redistributed beyond them.
- Version 0.4.0 to 0.5.0 (new feature).

## Tests

`tests/test_ai_framework_catalogs.py` (19): pinned digest and counts, cross-reference to AI RMF,
misprint recorded, unpublished IDs refused (4), published IDs accepted, packaged mapping valid,
ten catalog rejections (edition, draft, link-only, host, http, count, duplicate, pattern,
retrieved before release, extra text field), importer refuses unpinned PDFs and gaps. Existing
AI inventory and assurance tests pass.

## Limitations

- Other G0-07 frameworks (AI RMF 2.0 draft, MITRE ATLAS, OWASP 2026, ISO/IEC 42001 link-only)
  are not catalogued; they stay pattern-checked or unmappable as before.
- Extraction depends on poppler `pdftotext` output; a reviewer should spot-check the list.
- Mapping remains a candidate; independent review outstanding. Local Python 3.13.9.
