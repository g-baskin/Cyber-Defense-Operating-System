# ENG-023B frontend scaffold: evidence

**Gate:** G0-04 (closed for scaffold) and the ENG-023 web shell, under the maintainer's 2026-12-15 G3 synthetic authorization and choice of React + TypeScript with Vite served by the Python API. **Trace:** UI-001 (shell only), V14 (keyboard navigation, labels, untrusted text inert; data views not yet built), ADR-002. **Status:** tested-pass locally. Not accepted; independent review is outstanding.

## Implemented

- `web/`: Vite 8 + React 19 + TypeScript 6 (strict, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`). Exact pins, `.npmrc` `save-exact=true`, committed `package-lock.json`. Versions, licenses and integrity: [dependency baseline](../DEPENDENCY-BASELINE.md#frontend-web-workspace).
- `web/src/api/client.ts`: typed `/api/v1` client (`capabilities`, `whoami`). The bearer token is held in a `TokenStore` private field only (never web storage or cookies), sent only as an `Authorization` header with `credentials: "omit"`, `redirect: "error"`, `cache: "no-store"`. Base path and request paths must be same-origin absolute paths. Error bodies map to a closed set of server codes (`identity_*`, `purpose_not_allowed`, `authorization_denied`, `audit_unavailable`, `operation_failed`, `invalid_request`) plus client codes (`network_error`, `invalid_response`, `unknown_error`). Success bodies are shape-checked. Server text is bounded to 500 characters and kept as data. A 401 clears the token.
- Shell: sign-in screen for the development token (labelled password field, hint, `role="alert"` errors showing the code, request ID and server message as text); layout with a skip link, labelled `Workspace` navigation (Sources, Coverage, Evidence, Detection, Compliance, AI inventory, Agents) as real links with `aria-current`, focus moved to the section heading on navigation. The skip link focuses `main` without changing the URL hash, so the routed section is kept (PR #27 review fix). Sections show a "not built yet" notice that states no data is not the same as no data.
- Lint guards: ESLint forbids `dangerouslySetInnerHTML`, `innerHTML`/`outerHTML` and `localStorage`/`sessionStorage` in source.
- Design: system fonts, near-black on off-white with a deep green accent, flat surfaces and thin rules, 2px radii, visible 3px focus ring. Computed contrast against the page background: text 16.4:1, muted 8.0:1, accent 9.3:1, error 7.1:1, white on accent 9.6:1. No automated contrast or screen-reader test was run.
- CSP: built `index.html` gets a `Content-Security-Policy` meta tag (`default-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'`), added only at build because the dev server injects an inline script. The API also sends the policy plus `frame-ancestors 'none'`, `nosniff`, `no-referrer` and `X-Frame-Options: DENY` on workspace responses.
- `src/cdos/api/web.py` + `Settings.web_dist_dir` (default `web/dist`): when `index.html` exists, a catch-all route registered after every API route serves files from inside the build directory (resolved path must stay inside; symlinks out are refused) and falls back to `index.html` for extensionless paths. `/api`, `/health`, `/docs`, `/redoc` and `/openapi.json` prefixes never fall back and return the JSON `not_found` error. Without a build, nothing is registered.
- CI: separate `web` job, `contents: read`, checkout and `actions/setup-node` v7.2.0 pinned by commit SHA, Node 22.17.0, `npm ci`, lint, typecheck, `npm test -- --run`, build.

## Executed checks (local, macOS, Node 22.17.0, npm 11.6.2, Python 3.13.9)

- `npm ci`, `npm run lint`, `npm run typecheck`, `npm test -- --run` (2 files, 27 tests after the PR #27 review fix), `npm run build` (`web/dist`, JS 226 kB / 71 kB gzip): pass. Built HTML contains the CSP meta tag.
- `npm audit --omit=dev`: 0 vulnerabilities (2026-12-15).
- `uv run --frozen ruff check .`, `uv run --frozen mypy src`, `uv run --frozen pytest -q` after rebasing onto `origin/main` (2026-12-16): ruff pass, mypy pass (103 files), pytest 980 passed, 104 skipped; after the PR #27 review fix 982 passed, 104 skipped; after rebasing onto ENG-023a (#28) workspace routes, 1029 passed, 111 skipped, `mypy src` 115 files (PostgreSQL integration URLs not configured locally). `tests/test_web_ui.py` (19 tests, including ENG-023a `/api/v1/*` workspace routes never served the index, including a symlinked `index.html` outside the build, at startup and swapped after start): no mount without a build, index headers, assets, SPA fallback, missing asset 404, API/health paths never fall back, API routes take precedence, traversal and symlink refusal.
- Python 3.13.9 is a local deviation from the pinned 3.13.18. Hosted CI is authoritative.

## Limitations

- Shell only: no data views, filters, pagination or two-principal V14 checks yet; V14 remains not run.
- Keyboard reachability is tested by focusability and focus movement in jsdom, not with a real browser, tab-order simulation or assistive technology. Contrast is computed, not tool-verified.
- The development token flow is for synthetic evaluation only; no production authentication.
- `web_dist_dir` is relative to the working directory; packaged distribution of the built assets is not defined.
- No frontend SBOM or bundle license/notice file yet; required before external distribution.
- Independent review is outstanding. Nothing here is accepted or certified.
