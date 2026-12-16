# ENG-023e: Signed-in identity in the workspace header

**Executed 2026-12-16 | Branch `feature/principal-identity` (PR #64) | Version 0.5.0 → 0.5.1 | Result: tested pass locally for the bounded scope below. Not independently reviewed or accepted.**

Trace: ENG-023 (workspace UI), UI-001 / V14 (partial: keyboard and real-browser layout only), S12b (inert text). Synthetic data only. No new dependencies.

## What changed

- The topbar showed `<actor UUID> · tenant <tenant UUID> · <roles>` as one run-on line. It now shows the role first (for example "Analyst"), then `Tenant …<last 6>` and `Actor …<last 6>` in the muted monospace style.
- Each short ID is focusable. On hover or keyboard focus a popup shows the full ID, anchored to the topbar so it stays on screen at 390px. The popup text is visual only (CSS alt text `/ ""`). Screen readers get the full ID from visually hidden text, and the short form is `aria-hidden`.
- The topbar wraps whole items at narrow widths. "Synthetic evaluation", "Sign out" and the short IDs no longer break mid-label.
- Identity values are still rendered as inert text.
- The version bump regenerated `docs/api/openapi-v1.json` (`scripts/export_openapi.py`) and `docs/assurance/sbom.cdx.json` (`scripts/build_sbom.py`). Neither file was hand-edited.
- `web/vite.config.ts` lets Vitest process only `src/styles.css`, so the layout test can read its rules.

## Executed checks (local, macOS, Python 3.13.9 venv, Node 22, PostgreSQL 16.16 pinned digest via `compose.yaml` on a loopback port)

| Check | Result |
|---|---|
| `python scripts/build_sbom.py --root <worktree> --check` | pass (up to date) |
| `python scripts/export_openapi.py --check` | pass (exit 0) |
| `ruff check .` | pass |
| `mypy src` | pass (187 files) |
| `pytest` (full suite, PostgreSQL integration enabled) | 1693 passed, 2 skipped (destructive restore not enabled; `web/dist` not built at run time) |
| `tsc --noEmit` | pass |
| `eslint .` | pass |
| `vitest run` | 5 files, 104 tests passed |

New tests in `web/src/components/Layout.test.tsx`:
- Role first, short IDs, full ID as screen-reader text and `data-full`.
- Stylesheet contract for narrow widths: the topbar wraps, labels and IDs don't break, and the popup is bounded, wraps long IDs and is silent to assistive tech. jsdom has no layout engine, so this pins the rules rather than measuring pixels. Removing `flex-wrap: wrap` makes the test fail (checked).
- Keyboard order: tenant ID, then actor ID, then Sign out. Each ID takes focus and exposes the full ID.

## Real-browser check

Done with `scripts/v14_browser_harness.py --database` (synthetic two-tenant world) on the built `web/dist`, in headless Chromium. Signed in as `a.analyst`: actor `442e1714-2861-5c1e-a4bf-3a79ea8cf400`, tenant `00000000-0000-4000-8000-00000000000a`, role analyst.

- **1280px:** the header is one row, 67px high, and the nav starts at 67px. The role sits above the IDs, right-aligned before Sign out. No horizontal scroll.
- **390px:** the brand and mode are on row 1. The identity block and Sign out are on row 2, 99px high, and the nav starts at 99px. Each ID is one line (16px). No horizontal scroll.
- **Focus:** the full ID appears in the popup at both widths without clipping. The `::after` content is `"…" / ""` (visual only).
- **Colours:** the role uses `--ink` (#1a1c1e) and the IDs use `--muted` (#4a4f55), the existing tokens (16.4:1 and 8.0:1 on `--paper`).
- **Console:** only a `favicon.ico` 404, which the app doesn't ship. No API errors.
- Screenshots are local only and not committed (`.gg/` is gitignored): `shot-1797446833649-1.png` (1280), `shot-1797446833753-2.png` (1280 focus), `shot-1797446834588-3.png` (390), `shot-1797446834657-4.png` (390 focus).

## Reviews (author self-review, not independent)

- **Security:** no new data exposure, since the full IDs were already in the DOM. Values reach React text nodes and an attribute only. CSS `attr()` renders as text, never markup. No new dependency, network call or auth change. Test-only config change. Findings: none medium or higher.
- **Quality:** one low finding fixed in this package. CSS-generated popup text could be read twice by screen readers, so it now uses empty alt text. Open low findings, not fixed: multi-word roles render as sentence case ("Ai reviewer"); the IDs are focusable `span`s without a role.

## Limitations

- No screen reader (VoiceOver/NVDA) run. The assistive-technology part of V14 stays blocked.
- At 390px the Sources table body is unreadable: column headers break one letter per line. This predates the change and is not addressed here.
- `/whoami` returns IDs only, so display names for people or tenants need an API change.
