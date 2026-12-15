# P0.8 — Security policies and release controls

**Version 0.1 | 2026-12-15 | Proposed mandatory engineering baseline; not an operating policy attestation.** Policies apply to development and evaluation planning. Implementation, enforcement validation, production approval, specific legal obligations and control ownership must be established separately.

Read [AGENTS](../AGENTS.md), [architecture](ARCHITECTURE.md), [regulated enterprise requirements](REGULATED-ENTERPRISE-REQUIREMENTS.md), [engineering backlog](ENGINEERING-BACKLOG.md), [validation plan](VALIDATION-PLAN.md), [threat model](THREAT-MODEL.md). A design requirement cannot be waived merely to improve demo convenience. If a policy cannot be enforced, document blocker and stop affected operation; do not bypass or silently claim success.

## 1. Scope, responsibility and operating modes

| Mode | Allowed use | Required constraint |
| --- | --- | --- |
| Development | Original source/test development, approved public dependencies/schema/doc manifests, synthetic fixtures | Isolated least-privilege developer/build access; no tenant secrets, no real telemetry, no uncontrolled template or copied application code |
| P1 local evaluation | Synthetic fixtures only, local CDOS inventory/assessments and redacted report | Loopback-only, customer-hosted evaluation, synthetic tenants, runtime default-deny external egress, no paid service/model, no real source adapter or source writes, explicit evaluation banner |
| P2 authorized integration lab | Approved non-production sources containing synthetic data | Separate G4 review, scoped read-only identity, customer-approved source endpoint/authorization, credential vault, query limits, network policy, independent adapter verification |
| Future customer-operated/managed/regulated | Only once deployment-specific G5 evidence, approvals and requirements are met | No activation by feature flag alone; authentic enterprise identity, operations, data lifecycle, independently assessed applicable controls, agency/customer risk authorization and contracts as required |

P1 startup shall refuse unsupported production mode even if configuration requests it. Dev identity is not production authentication; no known default password, unauthenticated wildcard admin session, external ingress or live provider setup. Operator controls host and trusted local environment; evaluation does not prove multi-tenant SaaS isolation against a compromised host. Maintain non-production labels in installation docs, UI, exports and release notes.

Accountable roles: maintainer/product owner (scope and gate decisions), architecture lead (boundary/ADRs), release security owner (CI and provenance), platform operator (runtime/secrets/recovery), identity/security owner (authorization), source owner (eligibility/permissions), catalog/schema reviewer (profile/standard provenance), analyst (assessment), records/privacy custodian (evidence classification, retention, export), independent security/QA reviewer (negative tests and risks), customer compliance/legal/authorizing personnel (applicable scope and production approval). Roles may be fulfilled by a small team in development but sensitive approvals and independent production assessments require proper separation. Assign each role before applicable implementation/release gate; do not claim currently staffed controls. Agent cannot be an independent reviewer or approver.

## 2. Policy catalog and enforcement

All POL IDs are design requirements. S test groups verify selected P1 primitives only. Threat IDs and REG IDs are stable links. Version policies with review, effective time, scope, owner, revision reason and superseded version. Authorization decisions capture policy version. Never infer allow from missing configuration. Policy is independent of AI and cannot be modified by source content.

| Policy ID | Mandatory policy | Scope / tests and trace |
| --- | --- | --- |
| POL-01 Identity | Verify principal, membership and purpose on server; derive tenant from trusted context, no client-supplied tenant authority. Deny missing/expired/unknown identity. Development credentials generated per installation; refuse dev auth in production. Future OIDC validator uses approved library, issuer/audience/signature/timing and identity mapping; MFA/SCIM/SAML and privileged access scoped by deployment. | S01; TM-01/02/20; REG-01 |
| POL-02 Authorization | Enforce least privilege and deny-default operation/resource/parent/field scope. Every API and service/worker/connector/evidence/export operation rechecks authorized tenant and current rights; never use UI-only rules or model decision. Source writes disabled in evaluation. | S01, S06; TM-02/04/19; REG-01/06/12 |
| POL-03 Tenant isolation | Composite tenant-scoped resource relationships, transaction-bound context, safe pool reuse, repository constraints, RLS as defense-in-depth; no superuser/owner/BYPASSRLS privileges in runtime; segregate migration/backup/audit operations. Restrict queues/cache/artifacts/retrieval and report. No public catalog contamination. | S01c, S02; TM-02/03; REG-01/02/09 |
| POL-04 Data classification/privacy | Classify all records before processing/storage/display/export. Minimize, purpose-limit, sanitize/redact. No real customer/regulated data or private research in public repo or P1. No raw payload replication by default; permitted scope, retention and source semantic provenance preserved. | S02/S03/S05/S12; TM-07/13/14; REG-02/05/07/12 |
| POL-05 Egress and external access | Runtime network denies external endpoints and arbitrary target or callback; only necessary local services allowed with verified binding; no external AI/live source. Catalog/build acquisition controlled separately, approved origins, bounded retrieval. Future endpoint enablement requires G4/TB-08 controls. | S02, S06; TM-05/08/21/24; REG-02/06/10 |
| POL-06 Secrets and cryptography | Generate scoped non-default secrets; store outside source/fixtures/logs/jobs; redact and never expose keys. Restrict service secret access. Use reviewed libraries rather than custom crypto; exact production TLS/encryption/key management/validated module configuration where applicable, independent verification. P1 not cryptographically certified. | S03; TM-07/15/20; REG-03 |
| POL-07 Execution budgets | Typed operation and approved fixture IDs; deny arbitrary query strings, shell, paths, executable content and external network. Explicit UTC interval, field/predicate/row/byte/size/cost/time/concurrency limits, bounded retries, leases and cancellation; recheck authorization prior to executing any job or export. Mark partial or failed, never false complete. | S02/S06/S09; TM-04/05/11/12; REG-06/07/09 |
| POL-08 Audit and accountability | Record correlated attributable actor/tenant, policy version, decision, actor purpose, resource/source, operation, UTC time, result and run ID. Denied attempts captured when audit available. Runtime append role cannot mutate/delete; access/export separate. Block successful sensitive flows on audit failure and surface redacted incident/health alert; independent checkpoint/operating evidence later. No unsupported tamper-proof/WORM claim. | S04; TM-09/10/16/18/19; REG-04 |
| POL-09 Evidence, quality and provenance | Retain versioned authorized native locator or digest/copy only when approved, query scope/time, completeness, source/mapping/schema version, classifications/uncertainty, reviewer and status. No verified absence or regulatory pass from missing evidence, ATT&CK mapping or AI. Preserve original lineage and version history; no fabricated hash/access proof. | S07/S11; TM-06/10/12/18/19; REG-07/11 |
| POL-10 Records lifecycle | Separate applicable records classes from all telemetry and mutable metadata. Scoped retention/hold/deletion/export config, authorized role, hold overrides deletion; document data not retained and limitations. P1 hold/deletion simulated with synthetic policy, no legal retention period assigned. Future records counsel and independent assessment for WORM or applicable audit-reconstruction preservation. | S05/S12; TM-13/14/25; REG-05/12 |
| POL-11 Secure development and supply chain | Independent CDOS code/tests; no private or external competitor source copied/ported. Approved dependency/source provenance, licenses, lock/digest, SBOM, scan/review, least privilege CI, separate environments, signed release/provenance as applicable; no high/critical blocking risk or unsafe artifacts. | S08/S10; TM-15; REG-08/10 |
| POL-12 Vulnerability and incident response | Coordinated private vulnerability intake, triage/owners/severity, remediation/verification before affected release gates. Protect evidence, revoke authorized compromised scope, restrict boundary, recover and review. Customer/contract/legal reporting clocks determined for actual scope, not universal. | S09d/S12c; TM-07/09/15/16; REG-08/09/10/12 |
| POL-13 Resilience and recovery | Fail closed on sensitive operations, bounded job retries and tenant-scoped backup/restore test, redacted operational health and recovery logs. Measure performance and documented limitations; production RTO/RPO/SLO based on actual BIA and verification. | S09; TM-04/11/16/17/18; REG-09 |
| POL-14 Model and workflow governance (future) | Model never authority; no P1 model invocation or writes. Future provider and instructions/model/tool versions approved, opt-in destinations, data-use/review/retention constraints, tool allowlists and deterministic policy; independently rechecked actor, tenant, target, args, approval and expiry for action, verification/recovery. Never store private model reasoning; record evidence, action rationale and decisions. | S06 (disabled-mode checks); TM-08/22/23; REG-06/12 |
| POL-15 Supplier and deployment oversight | Inventory approved software/standard/data/model sources, vendor/subprocessor scope, versions/rights, permission, geography and data handling; review contracts and exits for actual deployment; no inferred CDOS approval from underlying provider. | S10; TM-06/15/21/24/25/26; REG-10 |
| POL-16 Independent assurance and change control | Versioned requirements, test/evidence and gap/exception owner; distinguish plan, implementation, testing and independently assessed. Control scope/applicability and approval, evidence/POA&M, no blanket SOC 2/FINRA/FedRAMP/FIPS/etc. claim. Reassess material change and gate. | S11, V00; TM-12/19/20/25/26; REG-11 |

## 3. Identity, authorization and role design

Policy request (server-derived): authenticated principal + membership, tenant, role/operation, scoped resource/source or parent, permitted purpose and field set, time window and numeric budget, policy version and job/approval context when applicable. Policy response: allow/deny, reason code, decision ID, policy version, limited authorized scope and expiry. Deny when any required element is missing/invalid/unrecognized, when policy unavailable, when authorization revoked, source unsupported or scope exceeds cap. A request is not a permission grant. Human approval never replaces authorization, and independent audit must exist for sensitive actions.

Proposed evaluation roles (source writes and real customer data not enabled):
| Operation | Fixture tenant admin | Analyst | Evidence reviewer | Runtime worker | Catalog reviewer |
| --- | --- | --- | --- | --- | --- |
| Manage scoped synthetic sources/owners | Allow with policy/audit | Deny | Deny | Deny | Deny |
| View authorized profile/source metadata | Allow | Allow | Read scoped | Job-bound read | Public approved catalog only |
| Request/cancel own scoped assessment | Allow | Allow per source | Deny unless separately granted | Execute current authorized lease only | Deny |
| Read findings/evidence | Allowed tenant and purpose | Allowed source and purpose | Review scope only | Job-bound minimum | Deny tenant evidence |
| Export evidence/report | Separate explicit export capability | Separate explicit export capability | Separate explicit export capability | Deny direct export | Deny |
| Review public profile/mapping release | Separate catalog role required | Candidate suggestion only | Deny unless separate | Consume approved version only | Review/approve independently of author |
| Alter audit/identity policy/source external state | Deny runtime alteration | Deny | Deny; audit read separately scoped | Deny | Deny |
| Delete held evidence or approve own agent action | Deny | Deny | Deny | Deny | Deny |

Roles describe maximum candidate permissions; resource/purpose checks can further deny. Separate dev setup/bootstrap and migration/backup identity outside ordinary runtime; document elevated access. No agent privilege in P1. Later system admin, security reviewer, records custodian, IdP and privileged operator policies require independent separation, time-bound entitlements, break-glass review and revocation. A platform admin must not automatically inherit tenant access. Track authorization negative tests for every new operation.

## 4. Data handling rules and records lifecycle

| Classification | Examples | Evaluation allowed handling |
| --- | --- | --- |
| Public | Approved public standards IDs/document links, independently authored catalog/profile and fixtures | Publish only after provenance/license/rights check and reviewed status; sanitize untrusted text. Never include private tenant metadata. |
| Tenant-scoped synthetic | Simulated inventory, owner names, telemetry evidence, findings and reports | Scope to tenant/purpose, minimize stored fields, no default raw copy; redaction and authorized export; label fixture and simulated scope. |
| Security-sensitive | Synthetic audit, authorization decisions, job failure metadata, assessments/build logs | Role-separated access, redacted details, local storage, no unapproved public artifacts; redact before telemetry/observability. |
| Secrets | Dev-generated credential, access token, cryptographic key, CI/release identity | Not in code/example/data/queue/audit/model/report; protected dedicated storage and scoped access; generated separately; rotation/revocation design. |
| Customer-confidential/restricted | Real logs, PII, customer/account/card data, CUI, regulated records, prompt/embedding context | **Prohibited in P1.** Future only with approved scope, minimization, data owner authority, control deployment and retention/residency/legal requirements. No private client material in public repo ever. |

Source evidence and profile release history preserve independent time and version references. Evidence native locator/hash permitted only if source data accessible and approved; if unavailable, record limitation; never substitute actual raw payload into public evidence. Exports are explicitly requested, authorized, redacted, scope-bound, safe-serialized, size-limited, and audited. Future customer records may require durable hold, retention and lawful deletion; govern separately from mutable operational metadata, logs and copies. Deletion under active legal hold denied by default; legal/records custodian decides approved disposition in production. No hard-coded statutory retention period for all logs. For local synthetic evaluation, documented test profile only with hold precedence and explicit teardown/reset, no real record designation.

All external model data use is disabled in P1. Future prompts/retrieval/embedding/model output/tool arguments, cache and logs inherit classification/purpose/tenant; external endpoint and data-use/training/retention terms reviewed before opt-in, no customer model training by default. No external observability export by default, no prompt containing raw secrets. Separate public-knowledge from confidential-evidence retrieval.

## 5. Secure design/build/release workflow

1. Intake and threat review: task ID/requirements, proposed independent design, reviewed profile/version/source and allowed usage. Avoid unapproved dependency or licensed dataset; stop on uncertainty. Boundaries and security impact considered before code.
2. Controlled source: small changes, appropriate reviewer, no direct bypass of security gates or secret-bearing CI. For a public repository use protection/review settings supported by repo, restrict workflow permissions and deployment/release credentials from untrusted PRs. This policy is not evidence that branch protection is already enabled.
3. Dependencies and builds: pin supported package/artifact/OCI digest and transitive locks, record source/license/attribution, SBOM, scan dependencies/containers/IaC as used, secret detection, SAST, tests. Verify actual artifacts/provenance and approved tooling. Sign and verify release artifacts at applicable publishing gate; never claim signatures absent evidence. Separate developer, CI and production identities; no live data.
4. Testing: unit/contract/integration/end-to-end and negative cases, scope-specific threat checks, independent review and test manifest. Security checks gate merge/release; document blocker or eligible exception with expiry. No fabricated scan/pass results. Revalidate changed requirements, schema, dependency and policy.
5. Distribution: local synthetic evaluation labels and limits, documented supported versions, dependency SBOM/provenance/notice, reproducible run instructions, test results and known issues, no undisclosed cloud analytics or subscriptions. No production operating claims from a release package.
6. Vulnerability handling: private coordinated report route must be established before external release; no public posting of secrets/exploit procedures. Assess scope/severity and owner, verify remediation with regression tests, communicate appropriate release/advisory without confidential details. Exact severity-based patch/notification SLAs reviewed for deployment/contract; no universal deadlines promised. Maintain triage and restricted evidence.

References: [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final), [OWASP ASVS](https://asvs.owasp.org/), [OWASP API Security](https://api-security.owasp.org/). Use applicable current versions and independent security review; no claim of certification.

## 6. Incident response and continuity (evaluation vs later production)

Evaluation incident examples: isolation/credential leak, accidental network attempt, unsafe artifact, integrity failure, untracked job, suspected data tampering, malicious/untrusted content, availability issue. Synthetic evidence only; actual real-data exposure is an unexpected severe boundary violation requiring immediate containment and user/owner notification.

- Detect/classify and capture time of awareness/determination/source as distinct when relevant, owner, boundary, suspected impact and evidence, without exposing sensitive details.
- Contain with authorized action: suspend affected operation/worker and deny egress/access; preserve relevant evidence and hold where needed; revoke or rotate affected credentials under approved authority.
- Assess scope, isolate compromised releases/data, review exposure, identify roots, preserve manifest and audit trail, communicate privately to responsible maintainers/customer contacts and security/compliance personnel as appropriate.
- Remediate, independently retest, restore from authorized scoped backup and verify integrity. Restore must not mix tenant scope or bypass holds; do not run unreviewed action to recover. Record limitations and residual risk.
- Document lessons, update threat/test/controls and risk register; measure actual recovery. Customer-specific legal/contractual awareness vs determination triggers, contacts and notification schedules must be approved before real data, not hard-coded from one regulator. Never automate official filing or external notification without authorization.

Production responsibilities and SLA/RTO/RPO are defined by actual operating boundary, BIA and contractual/regulatory scope, tested and reviewed; incident timelines/records and customer notification obligations differ across institutions. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) informs the incident-response design.

## 7. Exceptions, risk acceptance and nonwaivable release blockers

Risk exception record: unique ID, requirement/POL/TM IDs, gate/boundary, owner, rationale, verified impact, compensating controls and test evidence, independent reviewer, maintaining authority, expiration/review date, rollback/termination trigger and approval reference. Statuses pending/approved-for-scope/expired/revoked; expired or unapproved exception cannot authorize operation. No indefinite waiver. Later customer risk acceptance remains additional and scoped; no blanket regulatory approval.

Nonwaivable P1 go/no-go blockers:
- Real customer/restricted data or live connector/model in evaluation; unsanctioned external egress, public runtime binding or arbitrary external request.
- Unauthorized tenant/object/role access, privilege bypass, revoked authority continuing execution, known cross-tenant leak or insecure default/dev identity promoted to production.
- External source mutation or unrestricted execution (shell/query/file/network/model tools).
- Secret leakage, unapproved dependency/source provenance/material copying, unsafe release artifact, or critical/high unresolved in-scope security threat.
- Evidence fabricated/incorrectly scoped or material incomplete/denied result misrepresented as safe/verified; sensitive success when required audit is unavailable; unapproved deletion under hold.
- Unrun/failed mandatory security tests or missing required independent reviewer evidence at gate; no claim of compliance or approval based on specification alone.

G0 approve design and artifact verification; G1 test foundational trust boundaries; G2 execute vertical-slice tests; G3 accept full scoped MVP only with recorded evidence; G4/G5 independent approval before new trust boundaries or regulated use. Each release requires a signed-off scope statement identifying implemented, tested, unverified, deferred and inapplicable features; documentation status is not a test status. If policy or test is blocked, stop affected implementation or release and request maintainer/security decision, not a shortcut.

## 8. Policy maintenance

Review policies when ADR, requirement, vendor/dependency release, model, data class, auth, evidence/record lifecycle, deployment/host/network, provider responsibilities or applicable law/contract changes; document owner and update scope/risk/controls/test plan. At each gate verify references, provenance and applicability. Use source register and machine-readable evidence mapping; never reproduce restricted standards or competitor analysis in public docs. All policies currently proposed and not independently assessed.
