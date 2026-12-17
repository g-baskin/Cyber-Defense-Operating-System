# ENG-023f: Phone-width workspace layout

**Executed 2026-12-17 | Branch `feature/narrow-tables` | Version 0.6.0 → 0.6.1, renumbered 0.7.1 after #67 merged | Result: tested pass locally for the bounded scope below. Not independently reviewed or accepted.**

Trace: ENG-023 (workspace UI), UI-001 / V14 (partial: layout at phone width only). Synthetic data only. No new dependencies.

## Defect

At 390px the Sources table broke its column headers one letter per line. The cause was `overflow-wrap: anywhere` on table cells, which let a column shrink to one character. The fixed 13rem side menu also left about 100px for content, so wide dropdowns and the label column of detail lists overflowed the page.

## Change (`web/src/styles.css`)

- Table cells use `overflow-wrap: break-word`, so columns keep whole words. Wide tables scroll inside the existing `.table-wrap`, and `.content` can shrink (`min-width: 0`).
- `select` is capped at the available width.
- Below 40rem the side menu becomes a wrapping row of links above the content. The current section is marked with an underline instead of a left bar. Content padding shrinks, and detail lists (`.fields`) stack label above value.

## Executed checks (local, macOS, Node 22.17.0)

| Check | Result |
|---|---|
| `tsc --noEmit` | pass |
| `eslint .` | pass |
| `vitest run` | 5 files, 106 tests passed |
| `pytest tests/test_api.py tests/test_release_assurance.py tests/test_workspace_api.py` | 73 passed |
| `scripts/build_sbom.py --check`, `scripts/export_openapi.py --check` | pass |

New tests in `web/src/components/Layout.test.tsx` pin the stylesheet rules: cells break at words, not anywhere; tables scroll in their wrapper; content can shrink; the phone media query stacks the menu and the detail lists; and selects are capped. Reverting the cell rule to `anywhere` makes the test fail (checked).

## Real-browser check

Done with `scripts/v14_browser_harness.py --database` (synthetic two-tenant world, separate disposable PostgreSQL) on this branch's `web/dist`, in headless Chrome, signed in as `a.analyst`.

- **375px content width** (390px window minus scrollbar): Sources, Catalog, Evidence, Jobs, ATT&CK, Detection, Compliance, Agents, AI assurance and Cases have no element extending past the viewport outside a table wrapper. The page scroll width equals the viewport. Before the change, Sources was 420px wide and AI assurance 508px.
- **Sources at 390px:** headers read as words, and the table scrolls horizontally inside its frame.
- **1280px:** layout unchanged (side menu, single-row filters).
- **Console:** only a `favicon.ico` 404.
- Screenshots are local only and not committed.

## Limitations

- No screen reader run (V14 assistive-technology scope stays blocked).
- At phone width, wide tables need horizontal scrolling. There is no card or stacked-row layout.
