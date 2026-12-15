# Telemetry Knowledge and Vendor Documentation Intelligence

**P0.5 supporting specification | v0.1 | 2026-12-15 | Planned, not implemented.**

## 1. Core knowledge model
CDOS knows a product's documented possible telemetry separately from deployed configuration and actual observed data. For each product, release, edition, region, management mode, transport and event family, store a reviewed profile based on authoritative documentation. A customer instance binds to a profile, with unknowns explicitly shown. No vendor document proves that a specific customer enables, forwards, retains or has access to the data.

### Profile dimensions
- vendor_id, product_id, family, release/build/version range, edition/license/feature conditions, deployment mode, region, lifecycle.
- event_family and native event/log type, purpose, expected cadence (event-driven/scheduled/periodic), source component, native format/schema version and transport (API, syslog, export, webhook, native query, storage).
- field semantic contract: native path, type/unit, source object/role, cardinality, nullability, conditional requirement, enum semantics, timestamp origin/precision/timezone, redaction, version introduced/deprecated if documented.
- documented capability, prerequisites (feature/audit policy/license, routing/forwarding, retention, export scopes), known limitations, source documentation pointer and verification state.
- canonical OCSF class/attribute candidate, mapping version, transform, loss/ambiguity, test fixture ID, reviewer/date and candidate/reviewed/validated state.
- Source publication metadata: canonical URL, version/locale/API release, publisher, retrieval time, published/updated date if available, digest, status, source rights/terms, authenticated access requirement, last checked/last human verified, next review, change history and reviewer.

### Four different kinds of fields
1. **Collection/storage metadata**: collector, storage location, input path, repository, index and native parser tag. Not network endpoints.
2. **Native event semantics**: actual initiating actor, source/destination network participants, observed endpoint, device, original and translated addresses, process identity, original event time, outcome.
3. **Transport/process metadata**: forwarding sender, receipt/ingestion time, queue or parser status. Not necessarily origin or occurrence.
4. **Canonical projections**: reviewed OCSF semantic attributes tied to pinned schema, with mapping provenance. Do not force a source's original fields into the wrong concept; preserve ambiguous or unmapped values.

## 2. Starter example: PAN-OS and Splunk
Official PAN-OS traffic dictionary: https://docs.paloaltonetworks.com/ngfw/administration/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/traffic-log-fields
Official Splunk default fields: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.2/fields-and-field-extractions/use-default-fields
Splunk CIM Network Traffic: https://help.splunk.com/en/data-management/common-information-model/6.4/data-models/network-traffic

| Native concept | PAN-OS traffic example | Splunk layer | CDOS semantic handling |
| --- | --- | --- | --- |
| Event time | time_generated | _time assigned during indexing | Preserve device timestamp and interpretation; compare with indexed event time, never assume equal. |
| Receipt/index time | receive_time (management-plane receipt) | _indextime | Distinct processing stages and latency; preserve original timezone/precision. |
| Device/observer | serial / device name if supplied | host (input-assigned metadata) | Distinguish reporting firewall, collector/host tag and affected endpoint; verify identity. |
| Storage/input | Not fundamental session payload | index, source, sourcetype | Query locator and interpretation only. source is not source IP. |
| Original source/destination | src, dst | Extracted by parser/TA e.g. src_ip, dest_ip or CIM fields conditional | Source/destination participant and roles. Never use host, source, agent IP or collector sender as a replacement without semantic evidence. |
| NAT | natsrc, natdst, natsport, natdport, if applicable | Extracted field names depend on mapping | Preserve pre/post NAT separately and verify format; do not overwrite original. |
| Session attributes | sport, dport, app, rule, from/to, sessionid, action | Parser-dependent | Rule/action, application, zone and ports; ID scoped by reporting device and context. |
| Context | subtype, session end reason, byte counts, flags | Parser-dependent | Log stage and event meaning, units and direction; do not use empty fields as universal errors. |

Palo Alto Threat, System, Configuration, Authentication, URL, GlobalProtect and other event families have different field expectations; traffic-field requirements never universally applied to them. Pin firmware/release and format, including positional CSV vs customized output and management mode. A traffic field named logset describes a forwarding profile, not network security action. Source profiles must explicitly distinguish original device time, receipt, and indexing. If a user/client IP is behind NAT, proxy or collector, represent relevant roles instead of attributing identity solely by IP.

Splunk metadata is platform-owned and may be customized. CIM fields are conditional on sourcetype/extraction/add-on/data model. A configured index/sourcetype or successful saved search does not prove all expected events, correct CIM mapping, or sufficient retention. CrowdStrike FDR native sensor schemas differ from third-party Next-Gen SIEM parser schemas; Microsoft Sentinel tables/ASIM, Elastic ECS, Google UDM and other models require class-specific mappings.

## 3. Discovery and validation

Catalog-first: select product/profile; check scope; discover enabled logs, source names, access and native format; inspect small bounded samples; validate event classes, field/semantic availability, latency and known constraints. Sample-first: inspect permitted sample only; suggest candidate format/family based on deterministic signatures and (optional) model classification; require confidence and human confirmation; preserve unrecognized format. Never assume product/version from a single field.

**Coverage states** (independent axes):
- documented / candidate / retired; applicable / not applicable / unknown; configured / disabled / unknown; accessible / denied / unavailable; observed / not observed in specified window / partial / unknown; adequate / inadequate / unknown; tested pass / tested fail / not tested.
- A failed connector or partial window is not zero telemetry. Zero complete query results means no matching events within the exact accessible scope, not absence of underlying activity.
- Required fields conditional on event family, feature, format, product and use-case; distinguish missing, intentionally omitted, redacted, invalid, unknown, delayed and not applicable.
- Freshness: expected cadence/intentional delay and event-driven sparsity versus observed last seen. Separate measurement of event-to-receive and event-to-index lag. Set threshold per source and use case, not universal.
- Coverage denominator: eligible sources/assets/event families/fields explicitly defined. Show counts of verified sufficient, deficient, untested and unknown. Where denominator unknown do not produce a percentage. If nonempty known applicable denominator N, verified adequate A, report A/N as verified adequacy for that scope, plus unknown count. Observed coverage distinct from enabled and detection coverage. Detection test evidence required for validated detection.
- Owner, business criticality, recommended specific next step, evidence refs, disposition and comparison against previous version.

## 4. Documentation freshness service (planned)

| Stage | Requirement |
| --- | --- |
| Seed | Curated official-source registry with known profile/version/edition, access requirements and exact URLs; no scraping competitors. |
| Discover | Follow official release note indexes, documented APIs, versioned schema manifests and update feeds where permitted. Distinguish release channels/editions; avoid unbounded crawls. |
| Retrieve | Use approved domains, read-only HTTP, conditional requests (ETag/Last-Modified where supported), bounded size/time, safe redirect origin and rate limits. Respect terms, auth, robots/access controls and redistribution rights. |
| Detect change | Retain access status, last successful check, URL/version, upstream date when supplied, hash of permissible content or derived metadata. Detect added/removed event families/fields, changed meaning/units/conditions, deprecated endpoints or docs disappearance; distinguish transient errors from confirmed removal. |
| Review | Queue candidate change with provenance, affected products/mappings/use cases and confidence. Human review resolves conflicts. AI can suggest changes, never silently publish or treat document instructions as policy. |
| Validate | Run pinned schema and independent synthetic positive/negative mapping fixtures; preserve previous mapping profiles and backward compatibility or explicit migration. |
| Publish | Approved immutable catalog release, change log, rollback and source provenance. Avoid redistributing copyrighted text, proprietary examples or gated docs unless expressly authorized. |
| Notify | Flag stale/unverified profiles, impacted installed versions and requested re-assessments; do not change tenant forwarding, parser or detection configuration automatically. |

Proposed default checks: high-priority official public schema/API/release endpoints weekly, lower-priority monthly, daily for explicit supported machine-readable version feeds if justified by rate limits; per-source overrides with backoff, manual review and credentials only where separately approved. No scheduled crawler runs yet. Record last check separate from last human verification and last tested connector release. Recommend 30-day stale-review threshold for priority profiles, 90-day for lower priority when appropriate; risk-based overrides. Inaccessible/gated pages remain pointers with access-required status, never fabricate schema. Source content treated as untrusted data (redirect/SSRF controls, sanitization, prompt injection defense, no auto tool execution).

## 5. Data ownership and security
Store public-source knowledge independently from confidential tenant evidence. Customer source records, connector credentials, queries, business owner identities and real telemetry are never published to the catalog. No raw egress by default. Evidence references and redacted samples scoped and encrypted. Tenant isolation, least privilege, auditable query constraints, source retention/permission, policy owner and approval. Approved read-only operators only. Cost-aware query planner prefers source-scoped/time-bound metadata and sample/aggregate requests over broad scans. If source budget, retention, permissions or quality prevents a conclusion, explain the limitation explicitly.

## 6. Test and design backlog
- PAN-OS traffic vs system vs GlobalProtect data profiles, positional CSV and custom field variants; synthetic tests for timestamps and NAT.
- Splunk default metadata vs extracted CIM plus customized host/source/sourcetype, source type ambiguity, missing fields, capped and failed search; reference adapter first.
- Reference authentication and cloud audit fixtures, redacted source address and aliases, null fields.
- Catalog registry review, profile-version validation, provenance and update detection; review queue, test and rollback.
- Query result envelope with complete/partial/access-denied/unsupported/unavailable states and exact time bounds; tests for recency, lag, pagination, duplicates and empty results.
- Output telemetry coverage report with evidence, applicability, owner, remediation task and historical comparison.
- Crosswalk from official OCSF pinned class/attributes to source semantics using reviewed test fixtures; do not claim a mapping supported before validation.
- Integrate previous internal knowledge through original requirements and synthetic examples; private project details remain private. Source code not copied.
