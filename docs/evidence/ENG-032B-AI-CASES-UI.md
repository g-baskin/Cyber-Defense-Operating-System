# ENG-032B: AI assurance and Cases workspace screens

**Executed 2026-12-16 | Branch `feature/eng-032b-ai-cases-ui` | Result: tested pass locally for the bounded scope below. Not independently reviewed or accepted.**

Trace: ENG-032 (UI portion), ENG-036 (cases UI, gated), UI-001 / V14 (partial), AI-001/002/003/006 (V16-V18, A01/A07/A08 display), S12b (inert text). Maintainer authorized G3 synthetic work. Synthetic fixtures only. No new dependencies.

## What was built

- **Typed client** (`web/src/api/client.ts`, `types.ts`, `shape.ts`): `/api/v1/ai/frameworks`, `/ai/inventory`, `/ai/inventory/assets/{id}`, `/ai/coverage`, `/ai/framework-evidence` (ENG-032, #38), and the read endpoints of the cases API: `/cases`, `/cases/{id}`, `/cases/{id}/timeline`.
  - Every response is shape-checked. An AI framework view whose `conformance` is anything other than `not_assessed` (or absent) is rejected as `invalid_response`.
  - The cases error codes `request_too_large` and `unsupported_media_type` are mapped.
  - Identifiers are validated before any request.
- **AI assurance screen** (replaces the reserved "AI inventory" view):
  - A visible "No conformance assessment" note and an "execution is disabled" note.
  - Inventory: assets with unknown states shown as unknown, missing owners as "No owner recorded", and an incomplete population stated. Unknown models and memory stores, unresolved agents and tools, and gated tools are listed explicitly. An empty inventory is "not proof that none are in use".
  - Coverage by dimension: an unknown denominator reads "N of unknown total", and an unknown population reads "Unknown (reason)" and "Cannot tell", never complete.
  - Framework evidence: disclaimer, mapping status, missing links, and every requirement "Not assessed" with its reason.
  - Framework register: final, draft or community status; link-only or metadata-only handling.
  - Asset detail with relations; another tenant's asset ID shows as not found. Each section loads and fails independently, so a 403 is withheld in one section while the others render.
- **Cases screen** (read-only):
  - List with severity and status filters. The API has no server filters, so these narrow the loaded page only.
  - Detail from the untrusted case document, read field by field, with alerts and verdicts. An agent verdict shows as "Agent proposal, not reviewed by a person".
  - Redacted fields (`[masked]` or absent under redaction) show as "Withheld (redacted)", never as empty. The timeline is cursor-paged.
  - **Gated:** `CASES_API_ENABLED = false` in `web/src/routes.ts` until the cases API (PR #42) merges. Until then the Cases nav entry shows "Not yet available" and calls nothing.
  - The screen is built against that branch's provisional OpenAPI (local `feature/eng-036b-cases-api` at `4e8bd23`, read through git without touching its worktree).

## Executed checks (local, macOS, Node 22.17.0, npm 11.6.2)

- After rebasing onto `origin/main` (includes #38, #39, #41): `npm ci` (0 vulnerabilities), `npm run lint`, `npm run typecheck`, `npm run build`: pass. `npm test -- --run`: 5 files, 101 tests passed.
- New tests (`web/src/screens/aiCases.test.tsx`, additions to `client.test.ts`):
  - No-conformance and execution-disabled notes, every row "Not assessed", and no secure/compliant/conformant/certified/passes/meets wording.
  - Unknown denominator and population shown as unknown; unknown inventory items listed; hostile names rendered as text.
  - Empty inventory is not proof of none; a withheld section leaves the others rendering; a conformance claim is rejected.
  - Asset detail and cross-tenant not found.
  - Cases: list links and page filters, empty list, detail and unreviewed agent verdict, timeline, redacted fields as withheld, 404 as not found, 403 as withheld, keyboard focus on links, filters and paging, and the nav gate making no API calls.
- The AI part of `docs/api/openapi-v1.json` on main is identical to the #38 branch the client was written against; the API defines no new error codes.
- No Python changes; Python checks were not run for this package.

## Limitations

- The Cases contract is provisional: re-check the client against the merged cases OpenAPI and rerun the tests when flipping `CASES_API_ENABLED`.
- No real-browser or assistive-technology run (V14 remains blocked for that reason); keyboard checks are jsdom focus checks.
- No two-principal browser run against a live API; tenant scoping is enforced and tested server-side in ENG-032 and ENG-036.
- Independent review is outstanding. Nothing here is accepted or certified.
