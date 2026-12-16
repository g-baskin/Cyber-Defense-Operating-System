# P0.7 — Validation, acceptance and evidence plan

**Version 0.2 | 2026-12-16 UTC | Active test specification.** Bounded test results are recorded in evidence manifests and gate records. Cases without evidence remain unrun or blocked. This is not a performance/security assessment, certification or regulatory control pass.

Companion: [engineering backlog](ENGINEERING-BACKLOG.md), [architecture](ARCHITECTURE.md), [PRD](../PRD.md), [regulated baseline](REGULATED-ENTERPRISE-REQUIREMENTS.md), [threat model](THREAT-MODEL.md), [security policies](SECURITY-POLICIES.md).

## 1. Method and controlled test environment

- Unit tests: typed contracts, policy decisions, state transitions, parsers, field semantics, time calculations, redaction, coverage, idempotency.
- Contract tests: connector capabilities and typed request/result, validation/version compatibility, API paths/status/errors, evidence/export schemas, mapping against verified pinned OCSF artifact.
- Integration: actual selected PostgreSQL version with migrations/roles/RLS, API/worker/fixture processes and storage; synthetic tenant A and B with separate principals, records, jobs, sources, evidence and owners. Exercise authorization at all boundaries, not only mocked UI.
- End-to-end: local Compose on loopback, clean setup, synthetic-only catalog/fixtures, deterministic assessment, redacted report, replay, teardown. Capture runtime network evidence; test no external model, vendor, paid API or source mutations.
- Adversarial/failure tests: malformed/oversize data, untrusted markup, denied/partial/timeout/throttle, dependency outage, source mismatch, unauthorized context, failed audit writes, stale leases and cancelled work. Use harmless synthetic sentinel payloads; do not target real systems or include exploit instructions/credentials.
- Manual/independent review: design, code, source/license provenance, security scan triage, accessibility, report semantics, privacy, open risks and deployment boundaries. Full external penetration tests and applicable independent operational assessments are later gates. P1 security tests do not replace any regulated assurance review.

Test inputs and expected results are immutable versioned fixtures and independent test oracle specifications. No actual customer exports, telemetry, secrets, restricted government artifacts, malware or proprietary dataset. A fixture may represent field roles and defects without reproducing vendor confidential payloads. Retain exact source schema/version reference and independently authored record. In test reports, label synthetic data, environment, commit and test boundaries. Avoid private tenant details in public artifacts.

## 2. Minimum deterministic fixture suite

Create versioned fixture manifest with ID, synthetic tenant, product-profile candidate, event family, format/schema, date window (fixed UTC reference clock), source semantics, approved source reference, expected counts/quality/evidence outcomes and negative cases. Use no actual public-facing IPs or institution identifiers; use documentation/example ranges and invented identities. Fixtures not yet created.

| Fixture family / case | Expected observable outcome |
| --- | --- |
| F01 network traffic | Authorized complete window; distinct observer/collector/storage identifiers vs source/destination; original and optional NAT roles retained separately; native and event timestamps preserve meaning; reviewed OCSF mapping validates |
| F02 authentication | Actor vs target account/identity, success/failure/unknown outcome with conditional fields; use case applicability tied to required semantics |
| F03 cloud audit | Principal/resource/operation context, event/receipt/ingestion time where available, explicit unknown for absent or ambiguous context |
| F04 annotated optional fields | Missing conditional optional, required missing, explicit null, empty, redacted, malformed type, unmapped value distinguished; don't mark optional omissions as universally defective |
| F05 time quality | Bad/ambiguous timezone, stale according to declared cadence, late data, duplicate and measurable dropped count; genuinely sparse event-driven source not automatically stale |
| F06 query states | Complete nonempty, complete zero, partial page, denied, throttled, unavailable, invalid, cancelled, failed/timeout; no missing/timeout converted to count zero complete |
| F07 scope/identity | Same display name with distinct source IDs and unknown candidate; separate tenants, denied owner/source/object references, unassigned owner |
| F08 profile revision | Updated/deprecated field or event family, changed digest, unreviewed candidate, rejected import, rollback/replay using original approved version |
| F09 parser/transport | Independently authored JSON, CSV, syslog and key-value variants; unknown/malformed/oversized input, harmless suspicious text rendered inert; no external fetch or file path interpolation |
| F10 job/audit | Duplicate/idempotency, stale lease, permission revocation, bounded retries/cancellation, audit failure and denied mutation; evidence attribution intact or action blocked |
| F11 evidence/records | Scoped approved evidence and redaction, missing source reference, hold-vs-delete conflict, cross-tenant export failure, integrity check; no full raw log copy |
| F12 no-model/offline | Same valid synthetic assessment/deterministic result with runtime external network unavailable; source write and model requests unsupported |
| F13 detection applicability | Required use-case attributes present vs ambiguous, missing or inaccessible; data adequacy separated from detection configured/tested states |

F01 is required at G2; G3 covers F01–F13 including all event families and formats. Negative F04–F12 subsets at G1/G2 must run as soon as the corresponding feature exists; exact subcase coverage recorded. Authentication/cloud examples are planned, not live-vendor verification.

## 3. Functional acceptance tests

Each row represents a group of independently recorded subcases. Implementation must produce actual assertions, expected result, fixture revision, output and evidence. Cases without an executed evidence record remain **not run**. G2 executes the relevant subset marked in ENG-016; G3 executes every V group.

| ID | Requirement | Procedure / success condition |
| --- | --- | --- |
| V00 | Design and dependency preflight | Verify scoped ADR approval, exact supported versions and artifact digests, approved source/terms, ownership/risk review; if unavailable, mark blocked. Record candidate pins separately from actual locks. No invented digests or unapproved schema ingestion. |
| V01 | TEL-001 | Import reviewed profile with product version, event family, semantic fields, conditions, official source/version and reviewer; reject incomplete/unapproved promotion, preserve retired/superseded version and apply version-specific field rules. |
| V02 | TEL-002 | Inventory and authorized discovery find fixture source, resolve scope only with evidence; distinguish unresolved duplicates/ambiguous IDs, deny other tenant, no real source probe. |
| V03 | TEL-003 | Confirm catalog-first path; classify JSON/CSV/syslog/key-value synthetic inputs with confidence/unknown, show alternatives, human confirmation/override audit; malformed/ambiguous/bounded inputs fail or unknown, not false mapping. |
| V04 | TEL-004 | For F06, verify event family, observed count (or unknown), time range, completeness and last seen. Complete zero distinct from partial/throttled/denied/unavailable; fixture sample size distinct from true total. Cap result and preserve limitation. |
| V05 | TEL-005 | Display native path/type/semantic role, conditionality, observed completeness and mapping version. Host/source/storage/parser metadata not automatically network identity; retain original/NAT and missing/redacted/invalid flags. |
| V06 | TEL-006 | Validate projection against verified, pinned OCSF release and class; known positive records validate, invalid/mismapped class rejected/quarantined with reason, native reference and unmapped fields/semantic loss retained if permitted. |
| V07 | TEL-007 | Seven independent states for documentation, applicability, configuration, access, observation, adequacy and tests; known eligible denominator and verified numerator, unknown count; denominator absent/zero means no percentage. No absence/safe conclusion from errors. |
| V08 | TEL-008 | Fixed reference clock, compare event/receive/ingest/query time, original timezone/precision, cadence. Distinguish invalid timestamp, stale, sparse-event normal, late, duplicate, dropped only if measurable; no inferred loss solely from missing record. |
| V09 | TEL-009 | Import change candidates from approved snapshots, diff/review status/stale flag, independent mapping tests, approved immutable release/rollback. No automatic promotion from doc or model; old assessments retain original version. |
| V10 | TEL-010 | Authorized report lists evidence IDs, native ref/digest when authorized, time/query/scope, statuses, counts/limitations, schema/mapping version, owner and gap. Re-run same frozen fixture/profile/clock/scope; compare canonical deterministic content ignoring generated IDs/collection timestamps; export scope/redaction and denied test. |
| V11 | TEL-011 | Assign, update and leave owner unassigned; source/owner same tenant or authorized mapping, history and audit visible only to authorized role; deny cross-scope update. |
| V12 | KNOW-001 | Verify approved OCSF release/artifact and selected ATT&CK identifier/version provenance and attribution. Reject unsupported/unlicensed content; preserve pinned data and review history. No full unapproved import. |
| V13 | DET-001 (P1) | Map independently authored scoped use case to required event families/semantic attributes. Test sufficient/deficient/unknown and not applicable; distinguish data suitability and detection validation; no claim of verified technique or control protection. |
| V14 | UI-001 | With two principals, query/filter/paginate source/profile/field-health/expected-observed/evidence/owner/status/time views; same values/limitations as authorized API and accessible keyboard navigation/labels. No inaccessible evidence via URL or hidden client state; untrusted text inert. |
| V15 | OPS-001 | Build from exact approved artifacts in controlled environment, launch fresh local synthetic demo with generated non-default credentials, no public binding, no paid or live API, no runtime egress, health/setup/assessment/report/restart/teardown. Preserve run docs and known limitations. |
| V16 | AI-001 | Register synthetic AI system/use case/provider/model/agent/tool/memory and owner/purpose/data/risk/lifecycle relationships; retain unknown/shadow state and deny cross-tenant reference. No live discovery or provider. |
| V17 | AI-002 | Register exact framework release/status (final/draft/community/controlled), provenance/rights and reviewed scoped mapping; reject unversioned/restricted import and never generate universal compliance score. |
| V18 | AI-003/004/006 | Validate synthetic AI operation/agent telemetry and coverage for identity/model/provider/tool/memory/policy/approval/result/time/classification; minimize content, preserve versions/evidence/unknowns and require no chain-of-thought or secret. |
| V19 | AI-005/020 | With model/network/tool unavailable, core assessment succeeds; policy contract denies unknown tool/target/arg/budget/stale approval and records decision without executing. Content in fixture cannot change policy or grant action. |

### AI security and governance validation groups

Unrecorded cases remain not run. These validate P1 schemas and disabled behavior, not a live model's safety.

| ID | P1 verification |
| --- | --- |
| A01 | Tenant-scoped AI inventory, owner/purpose/data/risk/lifecycle and cross-tenant reference denials; explicit unowned/unknown state |
| A02 | Model/provider/agent/tool/memory/instruction/policy versions and changes preserved; no mutable label treated as immutable proof |
| A03 | Sensitive prompt/output/secret/private reasoning excluded or minimized; redaction/classification/export negative tests |
| A04 | Model cannot authorize itself; policy service independently denies missing/unknown/expired scope, tool, target, arguments and budget |
| A05 | Retrieved/telemetry/document content remains inert and cannot become instruction, tool definition, approval or policy |
| A06 | No model/provider/tool/network call in P1; model-disabled fallback and no source writes; approval representation cannot execute |
| A07 | AI telemetry coverage has known denominator/unknowns and independent expected/configured/accessible/observed/adequate/tested axes |
| A08 | Framework mappings retain version/status/applicability/reviewer and cannot produce automatic compliance/authorization status |

See [AI governance baseline](AI-GOVERNANCE.md) AI-T01–AI-T15 for future model/agent tests at G4/G5.

### Coverage and replay invariants

- Signed or hashed artifact provenance is tied to actual bytes when authorized. Hash alone is not evidence of integrity against privileged alteration. Source reference and hash are distinct; no hash fabricated for inaccessible native event.
- Count verified adequate eligible family/field over known eligible population with scope/version/window. Display unknown population/status separately. For a known denominator N > 0 and numerator A, present verified adequacy A/N, include unknown count; never infer complete coverage of unobservable assets. No percentage if denominator absent or zero. Sample completeness measured over sampled rows; not population inference without validated design.
- A complete query with zero matching rows means only no matches in that exact accessible query scope/window. Denied, failed, partial, truncated or unavailable cannot imply zero activity. Source event timestamp not index timestamp; preserve both. Quality and data suitability are not detection efficacy, control effectiveness or compliance.
- Idempotent runs guarantee canonical semantic equality for fixed fixture, approved mapping, policy version and reference clock. Record independently generated run ID/time in evidence but exclude volatile values in replay comparison. Record invalidated replay when any substantive version changes.

## 4. Security acceptance groups

Each group has multiple mandatory named subcases. P1 verifies only scoped local evaluation controls. Future applicability and operating evidence must be independently assessed for real deployments. S groups align to REG IDs and [THREAT-MODEL.md](THREAT-MODEL.md). See evidence manifests for executed boundaries and remaining blocked/not-run cases.

| ID | Design requirement | P1 positive/negative verification and evidence | Later gate / limitation |
| --- | --- | --- | --- |
| S01 | REG-01 identity and authorization | S01a reject forged/unverified/missing principal or caller-supplied tenant authority; S01b exercise role/operation and object/parent/member scope for list/count/read/create/update/assessment/cancel/evidence/export, tenant A vs B; S01c DB transaction context missing, wrong tenant, pooled reuse, composite FK constraints, restricted runtime role and migration/backup separation; S01d revoke membership before worker execution, deny stale job/read; S01e refuse production mode/dev identity and test server-side session expiry. | OIDC/SAML/SCIM/MFA integration, JIT/PAM, break-glass, independent pen test and scoped operator lifecycle. |
| S02 | REG-02 isolation and egress | S02a verify only approved fixture IDs, reject unknown/unsupported connector and arbitrary path/destination; S02b runtime deny network beyond explicitly required local service connections, public binding/port inspection, no DNS/third-party calls or model; S02c tenant isolation in worker, evidence/export/restore, public catalog cannot contain private source records; S02d unauthorized artifact access, caches and candidate downloads denied; tests must use actual network/DB boundaries, not merely assertions in config. | Dedicated secure tenant workloads, regions, cloud/subprocessor residency, explicit allowlisted connector network. Local host/admin trusted. |
| S03 | REG-03 encryption and secrets | S03a establish generated unique local development credentials outside repo; deny credential in request/body/job/config example; S03b scan repo, fixture, report/error/audit/job/CI logs for synthetic secret sentinel and assert redaction/no leakage; S03c startup refuses default/insecure config, restrict DB and secret access; no real keys. | Validated TLS configuration, KMS/vault, key rotation/revocation/recovery, exact approved crypto module/config when required. |
| S04 | REG-04 audit | S04a trace identity, source/tenant/operation, correlation ID, scope/policy/version, decision, time and result, including denied reads/job requests; S04b runtime cannot mutate/delete audit or access wrong tenant, compare protected test digests for unauthorized change; S04c simulate audit insert outage, no sensitive action success or unrecorded executed job/export; deny remains denied even if audit unavailable, surface redacted health alert; S04d verify event/ingest/query UTC and audit correlation. | Independently protected integrity checkpoints/externally verifiable evidence, policy-based retention and independent operating assessment. |
| S05 | REG-05 records governance | S05a evidence/records label and scoped retrieval; S05b attempted delete of held synthetic record denied and audited, authorized expiry/deletion simulated according to test policy; S05c export readable allowed fields and manifest references, cross-tenant or unauthorized scope denied; S05d no original content claim if retained reference only. | Scoped legal/records review, applicable preservation mechanism, original reconstruction/production test, secure deletion and legal hold operations. |
| S06 | REG-06 governed AI and actions | S06a no external AI or source-write operation allowed, arbitrary commands/queries unsupported; S06b policy unavailable/unknown operation denies; S06c inert suspicious source/doc content never executes tool/changes policy or auto-approves, model-disabled core still works; S06d recheck actor, source and scope at worker/connector; no source mutations. | Separate model evaluation, tool and provider egress/retention, approval tied to actor/action/args/expiry/revocation, output/data leakage and injection testing. |
| S07 | REG-07 telemetry provenance | S07a reproduce V06/V10 with versioned source/mapping/query/time; S07b profile/mapping tamper/unapproved release rejected, invalid native/schema inputs quarantined; S07c F04–F06 wrong field semantics, incomplete/denied and stale distinguished; S07d evidence ownership and reference verification, no unsupported integrity or coverage claim. | Live scoped evidence reproducibility, source access identity, drift/semantic verification and authorized long-term proof. |
| S08 | REG-08 secure SDLC | S08a exact dependency/artifact lock/rights/digest review, SBOM for build candidate, secrets/SAST/SCA/dependency/license/container/IaC scan as applicable; S08b CI least privilege for untrusted PR, no repo secrets/customer resources to untrusted build; S08c test review and vulnerability triage with no blocking unresolved findings, trace release artifact to commit; S08d signed release/provenance verification before distribution when required by applicable release gate. | Branch protection and change approvals enforced in operating organization, signed production release and independently assessed vulnerability/patch process. |
| S09 | REG-09 resilience | S09a caps on window/fields/rows/bytes/concurrency/queue/deadline/retries; overbound input denied or partial with reason, not full success; S09b stale lease/duplicate/cancel/revoke/timeout and failed worker/fencing test, no overwrite by stale attempt; S09c backup/restore synthetic scope and isolation, no unsafe silent recovery; S09d simulated incident/availability/clock failure and documented response. | Scope-specific measured BIA RTO/RPO/SLO, DR and incident exercise, customer reporting requirements. |
| S10 | REG-10 supplier oversight | S10a provenance/terms/license register for public catalog, packages, images and standards, unsupported sources not imported; S10b no subprocessors/model/network in evaluation runtime except local services; record unresolved suppliers/permissions, exit/offline dependency consideration. | Vendor due diligence, contract/subprocessor residency/data terms, ongoing monitoring and exit/export/deletion plan per operating boundary. |
| S11 | REG-11 continuous controls | S11a map evidence to scoped requirement as pending/untested vs test result; no automatic pass from mapping, model or ATT&CK; S11b source/version/review freshness status, exception unapproved/expired and unknown remain unresolved; independent review manifest. | Applicable control selection, assessment procedures, OSCAL interchange, operating evidence, POA&M and independent evaluation. |
| S12 | REG-12 privacy | S12a classification/minimization, redact sentinel secret and disallowed fields before storage/render/export, no real telemetry; S12b report output escaped/safe serialization and no active content/formula injection, purpose/role-scoped access/error handling; S12c support/audit logs no raw secret or private reasoning, incident routing and hold simulation; S12d reject unauthorized export and no public upload. | Data privacy impact/transfer/retention review, approved incident notices/contracts, sensitive support access and customer-required policies. |

Audit availability caveat: if audit service is unavailable, do not disclose data or perform sensitive operations successfully; block new job/disclosure/mutation and record operational failure through independently controlled health/incident channels as feasible. No claim that every failed denial can be stored during database outage. Do not expose log contents or operational identifiers to an unauthorized principal.

## 5. Initial conservative engineering test limits (proposed)

Limits are **local synthetic evaluation defaults**, not measured capacity/SLA or legal retention periods. Enforce configurable hard upper bounds server-side before and during execution, revalidate on worker and apply to all pagination; tighter limits may apply. Change only via approved configuration and test rerun.

| Dimension | Proposed starting maximum | Validation expectation |
| --- | --- | --- |
| Query interval | explicit UTC start/end, max 31 days | invalid/reversed/all-time exceeds cap rejected |
| Sample rows / returned bytes | 1,000 rows; 2 MiB total serialized result | partial when capped; no silent count inflation |
| Fixture artifact | 5 MiB per approved file | reject larger/unsafe fixture; no archive upload |
| Field selection / filter | 50 fields, 20 predicates, bounded nesting depth 4 | reject unsupported AST/operation |
| Deadline / retry | 10 s connector, 30 s total job including retries, at most 2 attempts | timeout/partial; no extension on resubmit or stale lease |
| Concurrent jobs / queued jobs | 1 active per tenant, 2 global active, 5 queued per tenant, 20 global queued | bounded reject/retry-after, no indefinite backlog |
| Report/export | 2 MiB and authorized fields only | explicit partial/export limit; no raw source dump |
| HTTP body / listing | 256 KiB JSON requests; at most 100 objects/page | bound before parse; safe pagination; no hidden cross-scope count |

Measurements: actual latency, result sizes, retry frequency, memory, database growth and optional query counts in controlled evaluation; document test hardware, software, workload, window and limitations. Set performance budgets for real sources only after measured baselines and source cost/licensing approval. P1 evaluation fails on runaway work or silent limit bypass, not on an unsupported enterprise-wide performance claim.

## 6. Evidence manifest and acceptance status

For every test subcase create a JSON-compatible machine-readable manifest record with:
- test_id/subcase, requirement_ids, threat_ids (including AI-T where applicable), engineering_task_ids, gate, intended boundary, test type, expected outcome, actual outcome and safe output artifact reference;
- exact commit, dependency/image/schema/profile/mapping versions/digests, fixture ID/revision/digest, configuration (redacted), environment identity/time and controlled reference clock, execution timestamp, test runner version;
- result = not_run / blocked / pass / fail / not_applicable; not_applicable requires scope reason and reviewer approval; result pass requires assertion output;
- reviewer/approver role, date, evidence integrity reference (authorized digest), defects, residual risk status, retest requirement and linked approved exception/expiry if any.

Example planned record (not an executed result): test_id S01b; requirement REG-01/REG-02; boundary synthetic tenant A/B; expected unauthorized tenant resource denied; actual unset; status not_run; commit/artifact digest unset until run. A missing field is unresolved, not a fabricated value. Public evidence only synthetic/redacted; private regulated evidence in customer-controlled store.

Tests count as executed only with actual recorded assertion or documented manual observation. A failed/crashed test is not pass. No denominator including not-run as success. Report planned, executed, pass, fail, blocked, not applicable and unresolved counts separately. Historical result must remain traceable even after correction. Re-execute affected tests when schema, mapping, policy, auth, storage, dependency, artifact or scope changes.

## 7. Go/no-go checklist

| Gate | Required evidence before acceptance | Current status |
| --- | --- | --- |
| G0 | Maintainer design approval, scoped ownership, verified source/rights/artifact pins plan and resolved preconditions, explicit P1 data and test boundaries, planned test IDs and reviewed threat register; no implementation started | Planning prepared; approvals/artifact verification outstanding |
| G1 | Minimal scaffold, locked deps/artifacts, clean migrations, runtime policy/tenant isolation and local synthetic fixture controls; S01–S04/S06/S08/S09 negatives applicable to foundation; any applicable failure blocks dependent work | In progress: scaffold, S01c PostgreSQL, S01a/e identity and bounded ENG-005 read-only audit passed in CI run 10. S04b storage scope passed; full S04a/c/d blocked on job/export/source-time coverage. Connectors, jobs, evidence, complete fixture controls and independent review remain. |
| G2 | Network fixture end-to-end report, replay and required V/S subset tests; no secret/egress/tenant/source-write/audit integrity blocker; demonstrable local setup and limitations | Not started |
| G3 | All 15 P1 PRD requirements traced and V00–V19 plus applicable named S and A subcases passed or explicitly scope-approved N/A; four documented event families including synthetic AI operation/agent activity, four format cases, UI, replay, synthetic setup/restore, dependency scan/SBOM and review; no unresolved critical/high in-scope risk | Not started |
| G4 | Approved external non-production lab and read-only adapter-specific authorization, credential, TLS/egress, query and resilience tests, support evidence; no real customer data | Future |
| G5 | Deployment-specific legal/compliance and risk review, applicable REG controls tested/assessed, actual operating and assurance evidence, customer approval, independent attestation/authorization if required | Future |

No acceptance of critical security, unscoped egress, source mutation, cross-tenant disclosure, unsafe secrets, audit/evidence forgery, or known serious in-scope security failure by exception for P1. An unresolved planned mitigation means not verified. Independent security reviewer must review gate evidence; maintainer records decision and remaining limitations. Do not begin actual product implementation until G0 is approved; this document does not itself grant approval.

## 8. References

[NIST SSDF SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final), [OWASP ASVS 5.0.0](https://asvs.owasp.org/), [OWASP API Security Top 10 2023](https://api-security.owasp.org/), [PostgreSQL 16 row security](https://www.postgresql.org/docs/16/ddl-rowsecurity.html), [NIST incident response SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), [NIST AI 600-1](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence), [NIST SP 800-218A](https://csrc.nist.gov/pubs/sp/800/218/a/final), [MITRE ATLAS](https://atlas.mitre.org/), [OWASP Agentic Top 10 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/). These inform independent CDOS tests; they do not certify CDOS. Validate applicable version, licensing and scope before formal mappings.
