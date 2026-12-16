# ENG-026 release risk review (P1 synthetic evaluation)

**Prepared 2026-12-16 | Inputs: [threat model risk register](../THREAT-MODEL.md) section 5 (TM-01 to TM-20), [traceability matrix](TRACEABILITY.md) generated from the evidence manifests on the same commit. Status: open. Not an independent review, a release approval or a risk acceptance.**

## Method

- Each P1 risk keeps its inherent rating and owning role from the threat model. Evidence state is
  the generated test status for the S/V tests the register names: *pass evidence* (every planned
  sub-case has a local pass manifest and nothing beside it is blocked), *partial*, *blocked* or
  *no evidence*. Pass evidence is local tested results, not mitigation verification.
- Under threat model section 7, unresolved critical or high in-scope risk blocks acceptance, and
  critical/high P1 release blockers cannot be excepted. **No waiver or exception is recorded or
  proposed here.**
- Owners are role names from the register. Named accountable owners and an independent reviewer
  are not yet assigned; the maintainer is the acting owner (G0-11).

## Summary

- 9 critical and 11 high P1 risks. All 20 remain **open**: none has complete
  pass evidence for its named tests, and none is independently reviewed.
- Weakest areas: TM-15 (release supply chain; only S08b passes, S08a/S08c are blocked and signing
  is planned only), TM-13 (UI export/rendering; V14 blocked without a real-browser run), TM-20
  (exposure as production; V15 local demo blocked) and TM-05 (fixture/parser input; V03 blocked).
- Future risks TM-21 to TM-26 stay disabled with no residual rating (live adapters, AI tool use,
  source writes, hybrid workers, regulated records, shared SaaS). AI-T01 to AI-T15 are tracked in
  [AI-GOVERNANCE.md](../AI-GOVERNANCE.md); P1 keeps model and tool execution disabled.

## P1 risk register state

| Risk | Inherent | Scenario | Evidence state of named tests | Owner (role) | Status |
| --- | --- | --- | --- | --- | --- |
| TM-01 | Critical | Unverified identity, tenant assertion or role grants access to another scope | S01 partial | Identity/security | Open |
| TM-02 | Critical | Object, property, list/search/count or export omits tenant or resource policy | S01 partial, S12 partial | API/security | Open |
| TM-03 | Critical | Missing or stale tenant transaction context, overprivileged role, pooled connection or migration/restore bypasses isolation | S01 partial, S02 partial, S09 partial | DB/security | Open |
| TM-04 | Critical | Stale/duplicated/revoked job runs on wrong source or stale result overwrites evidence | S01 partial, S06 partial, S09 partial | Worker/policy | Open |
| TM-05 | High | Unsafe fixture selection, malicious or oversized/malformed input reaches unintended file or exhausts parser | S02 partial, S06 partial, S09 partial, V03 blocked | Connector/schema | Open |
| TM-06 | High | Malicious/stale catalog or incorrect schema mapping poisons telemetry semantics, leading to false findings | S07 partial, S10 partial, V09 partial | Catalog/schema | Open |
| TM-07 | Critical | Service credential or restricted value leaks in fixture, job, report, error, support/CI log or public repo | S03 partial, S12 partial | Platform/privacy | Open |
| TM-08 | Critical | Unapproved runtime network, external model, live source or telemetry leak leaves local environment | S02 partial, S06 partial, S10 partial | Platform/security | Open |
| TM-09 | Critical | Audit entry altered, omitted or misattributed | S04 partial | Audit/security | Open |
| TM-10 | Critical | Evidence attached to wrong tenant/source/version or altered | S01 partial, S07 partial, V10 partial | Evidence/schema | Open |
| TM-11 | High | Excess requests, repeated jobs or unbounded queries exhaust resources and distort results | S09 partial, V04 partial | Worker/ops | Open |
| TM-12 | High | Missing/partial/denied telemetry represented as confirmed absence or compliance/detection effectiveness | S07 partial, S11 partial, V07 pass evidence, V13 pass evidence | Telemetry/detection | Open |
| TM-13 | High | Export includes disallowed fields/scope or display treats untrusted text as active behavior | S01 partial, S12 partial, V14 blocked | UI/evidence | Open |
| TM-14 | High | Premature deletion under hold, over-retention, unapproved reconstruction claim or export | S05 partial | Records/privacy | Open |
| TM-15 | Critical | Unreviewed dependency/artifact, compromised build or secret leak via untrusted PR leads to insecure distribution | S08 partial (S08b pass; S08a/S08c blocked; S08d not run), S10 partial | Release/security | Open |
| TM-16 | High | Job/database/storage outage or backup/restore failure causes data loss/incorrect replays | S09 partial | Operations | Open |
| TM-17 | High | Public health/status/diagnostic output or support logs disclose security-sensitive operational context | S01 partial, S03 partial, S12 partial | API/operations | Open |
| TM-18 | High | Clock/timezone error, incorrect cadence or source-delay classification corrupts chronology and gap severity | S04 partial, S07 partial, V08 pass evidence | Telemetry/evidence | Open |
| TM-19 | High | Unreviewed owner/profile/risk exception change modifies expected scope or status without accountability | S01 partial, S04 partial, S11 partial, V11 pass evidence | Catalog/risk owner | Open |
| TM-20 | High | Evaluation mistakenly exposed publicly or promoted as production, using known default identity or untested operation | S01 partial, S02 partial, S03 partial, V15 blocked | Platform/security | Open |

## Open items before the P1 release gate

| Item | Risk / test | Owner (role) |
| --- | --- | --- |
| Complete S08: secret, SAST, license and container scans; PR isolation review; vulnerability triage record; signed provenance (planned: GitHub artifact attestations) | TM-15, S08a-d | Release/security |
| Run V15: clean offline local demo from exact artifacts (Docker/Compose never executed locally) | TM-20, OPS-001 | Platform/security |
| Real-browser and assistive-technology run of the workspace | TM-13, V14 | UI/evidence |
| Close blocked or partial sub-cases in S01-S12 listed in the traceability matrix | TM-01 to TM-19 | Per risk owner |
| Python dependency license review (uv.lock records no licenses; SBOM marks them unknown) | TM-15, S10a | Release/security |
| Evidence for V00 (design and dependency preflight) and A08 (AI framework mapping); manifests for ENG-002, ENG-025, ENG-032, ENG-038, ENG-040, ENG-041, ENG-042 | ENG-001, AI-002 | Maintainer |
| Assign named accountable owners and an independent reviewer; independent review of each package | Section 7 | Maintainer |

## Reassessment triggers

Rerun this review and regenerate the matrix when a boundary, dependency, schema, identity/role,
data classification, storage class or deployment scope changes (threat model section 7.3), and
before any G4/G5 work.
