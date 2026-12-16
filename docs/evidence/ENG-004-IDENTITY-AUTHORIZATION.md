# ENG-004 identity and authorization verification

**Executed 2026-12-16 | Commit `e3d3cdae264d350606df9938754fab2297440861` | Result: tested pass for the stated synthetic development boundary.**

This record covers development-only identity resolution and deterministic authorization contracts.
It does not complete G1 or provide enterprise/production identity assurance.

## Implemented boundary

- Opaque development credentials are supplied outside source code and stored only as SHA-256
  digests in the in-memory synthetic provider.
- Each development session binds one actor to one tenant membership and its current version.
- The server resolves tenant, roles, purpose, policy version and expiry. Caller tenant and role
  headers do not grant authority.
- Actor, membership and session state are rechecked on every protected request. Revocation or
  version change invalidates a previously resolved principal.
- Session expiry uses an injected UTC clock for deterministic testing.
- The role matrix recognizes fixture tenant admin, analyst, evidence reviewer, runtime worker and
  catalog reviewer. Unknown roles fail contract validation; unsupported operations, resources,
  purposes, policy versions and unavailable policy deny by default.
- API v1 identity errors use a safe envelope with code, message and server-generated request ID.
  Errors do not return credential, membership, stack or internal policy details.
- P1 now refuses `production` mode unconditionally, including when development identity is
  disabled.

## Executed tests

GitHub Actions run 8 passed all 43 tests: 35 unit/API/artifact/identity/policy tests and eight
PostgreSQL integration tests. ENG-004 coverage included:

1. missing, malformed and forged credentials;
2. session-bound tenant and role resolution despite forged caller headers;
3. fixed-clock expiry and unapproved-purpose denial;
4. actor, membership and session active-state checks;
5. membership-version and session revocation on the next request;
6. analyst allow/deny role matrix behavior and cross-tenant denial;
7. policy version mismatch and unavailable-policy denial;
8. safe 401, 403 and 503 error contracts; and
9. unconditional production-mode refusal.

The dependency audit reported no known vulnerabilities at execution time. This result is
time-bound.

## Remaining limitations

- S01b is not complete for every future list/count/create/update/job/evidence/export endpoint
  because those endpoints do not exist yet.
- Worker/connector revocation rechecks remain required when ENG-006 and ENG-007 are implemented.
- No OIDC, SAML, SCIM, MFA, PAM, public ingress, production account, persistent session or real
  customer identity exists in P1.
- ENG-005 subsequently tested the attributable protected read-only decision/denial boundary. See
  [ENG-005 verification](ENG-005-PROTECTED-AUDIT.md); actual job/export audit integration remains open.
- Independent security review remains required before G1 acceptance.
