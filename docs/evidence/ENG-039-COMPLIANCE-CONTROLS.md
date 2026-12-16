# ENG-039 (first part): versioned control catalogs and evidence-to-control mapping

**Executed 2026-12-15 UTC | Branch `feature/eng-039-compliance-controls` | Result: tested pass for the bounded subset below. Not independently reviewed or accepted.**

Traceability: ENG-039 (catalog, mapping and status portion), GRC-001, AI-002/V17 (rules only),
KNOW-001, REG-10/REG-11, S10a. Maintainer authorized the G3-ext synthetic extension on
2026-12-15. The mapping is a **candidate**; nothing here claims compliance, a score,
certification or that any control is implemented or effective.

## Pinned sources

Both from the official NIST repository `https://github.com/usnistgov/oscal-content`, tag `v1.6.0`
(annotated tag `8342d2e4798583f5bbbd1a6dc8b45e31ca0393f8`) = commit
`f0de6d8d8c059d374f15e0ae07508d82e370fc1d`, retrieved 2026-12-15 into a fresh temporary directory
(deleted afterwards) and treated as untrusted data. The CSRC CPRT JSON export returned HTTP 503
and was not used.

| Catalog | File | SHA-256 / size | Edition |
| --- | --- | --- | --- |
| NIST CSF 2.0 | `nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json` | `0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2` / 341,930 | CSF 2.0 (NIST CSWP 29, 2024-02-26); OSCAL catalog 1.2.1 |
| NIST SP 800-53 Rev. 5 | `nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json` | `64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb` / 10,448,237 | Release 5.2.0 (2025-08-27) |

Rights: works of the US government, public domain in the US; the repository waives rights
worldwide under CC0 1.0 (`LICENSE.md`). No exceptions found for these two files. NIST
endorsement is not implied (packaged `NOTICE`). The CSF OSCAL back-matter links to the initial
public draft PDF; CDOS records the final DOI `https://doi.org/10.6028/NIST.CSWP.29` instead.

## Import

`uv run python -I scripts/controls_import.py --csf <csf> --sp800-53 <sp> --retrieved 2026-12-15`
checks size and SHA-256 against the pins before parsing, rejects bad IDs, hierarchy mismatches,
dangling withdrawal targets and oversized titles, and writes `src/cdos/knowledge/controls/data/`.
A second run into another directory produced a byte-identical manifest.

| Output | SHA-256 | Counts |
| --- | --- | --- |
| `nist-csf-2.0.json` | `e87f7ced325bac9f3a9fe7cdc298bfdd02f9d9038e401993ce52da90e8f5f92c` | 6 functions; 22 current + 12 withdrawn categories; 106 current + 79 withdrawn subcategories |
| `nist-sp800-53-r5.json` | `d139e3c33d4b72316897c6acfa5856a1bd5adc763e8db1b012c973f053501f0c` | 20 families; 300 current + 24 withdrawn controls; 714 current + 158 withdrawn enhancements |
| `manifest.json` | `06776f3e4ada88e0fdba27ca4d003bd87462c82d2852fcc8f2d183438300f003` | |

Kept: IDs, titles, parent, withdrawn flag and incorporated-into/moved-to targets. SP 800-53
statement, guidance, parameter and 800-53A text is omitted. CSF subcategories have no title in
OSCAL, so their one-sentence outcome is kept as the title (public domain). Withdrawn CSF entries
are CSF 1.1 identifiers kept for history.

## API

- `cdos.knowledge.controls`: `load_control_catalog(framework)` verifies the output digests pinned
  in code and the manifest, then returns a frozen `ControlCatalog` with `current()` (raises
  `WithdrawnControlError` with replacement IDs, or `UnknownControlError`), `lookup()`,
  `children()` and `current_controls()`.
- `cdos.compliance`: `ControlMappingSet` (versioned, revisioned, digest-sealed, pinned catalog
  versions, entries of evidence type, control refs, rationale and applicability note);
  `validate_mapping`, `parse_mapping`, `load_candidate_mapping`; `approve`/`reject`/`retire` reuse
  the catalog transition rules and deny self-review; `assess_control_evidence(mapping, tenant_id,
  evidence, evaluated_at, scope=, not_applicable=)` returns `evidence_present`,
  `evidence_missing`, `not_assessed` or `not_applicable` per control with evidence IDs, plus a fixed
  disclaimer. Evidence from another tenant or duplicate IDs fail closed; unknown evidence types
  never count.
- Mapping eligibility (PR #17 review fix): only an approved mapping determines status by default.
  A candidate is used only with `allow_candidate=True`, and every result then carries
  `mapping_status=candidate`. Rejected or retired mappings (and candidates without the flag) give
  `not_assessed` with `not_assessed_reason=mapping_not_eligible`; human not-applicable decisions
  still apply. Scope or not-applicable references to a framework the mapping does not pin are
  rejected (`framework_not_pinned`), so every result's catalog version appears in the report.

Candidate mapping `cdos-evidence-controls` 1.0.0 r1 (content digest
`71b5f812e041ca8dee278e38ac67545bba65c920cc66ff805ec2e1e49b3f0192`, author
`agent:eng039-builder`, no reviewer): 12 evidence types, 34 controls (24 SP 800-53: AC-3/4/5/6,
AU-2/3/5/8/9/10/12, CA-7, CM-8, RA-3/5, SC-7/24, SI-2/4/7/10/12, SR-3/4; 10 CSF: GV.SC-04/07,
ID.AM-02, ID.RA-01/03, PR.AA-05, PR.DS-01, PR.PS-04, DE.CM-01/09). Each entry states its limits.

## Checks (local, uv CPython 3.13.9; CI pins 3.13.18)

`uv run --frozen ruff check .` passed; `uv run --frozen mypy src` passed;
`uv run --frozen pytest tests/test_controls_knowledge.py tests/test_compliance_mapping.py`
18 passed; full `uv run --frozen pytest` 523 passed, 52 skipped (PostgreSQL integration, not
configured locally; not counted as passing). `uv build` includes the data, NOTICE and mapping.

## Limitations

- Candidate mapping authored by an agent; independent review and maintainer approval are
  outstanding. `evidence_present` means a record exists, not that a control works.
- `EvidenceInput` is a placeholder until ENG-008 evidence records exist; `evidence_record`
  evidence cannot come from CDOS yet.
- Per-control CPRT URLs were not verified (CSRC unavailable); only catalog-level URLs are kept.
- No OSCAL assessment-results/POA&M export, AI framework catalogs (AI RMF) or other frameworks yet.
