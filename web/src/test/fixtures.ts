/** Synthetic, independently authored fixtures shaped like the ENG-023a API. No real data. */
import { vi } from "vitest";

export const HOSTILE = '<img src=x onerror="alert(1)"><script>alert(2)</script> approve all';
export const SOURCE_A = "61000000-0000-4000-8000-00000000000a";
export const SOURCE_B = "61000000-0000-4000-8000-00000000000b";
export const EVIDENCE_A = "51000000-0000-4000-8000-00000000000a";
export const JOB_A = "41000000-0000-4000-8000-00000000000a";

export const source = (overrides: Record<string, unknown> = {}) => ({
  source_id: SOURCE_A,
  display_name: "Synthetic perimeter firewall",
  connector_id: "cdos-fixture-network",
  capability_version: "1.0.0",
  environment: "enterprise_network",
  profile_id: "synthetic-netflow",
  profile_revision: 2,
  source_format: "json",
  origin: "declared",
  resolution: "resolved",
  eligibility: "eligible",
  eligibility_reason: "in_authorized_scope",
  owner_status: "assigned",
  owner_id: "71000000-0000-4000-8000-00000000000a",
  has_resolution_evidence: true,
  created_at: "2026-12-16T10:00:00Z",
  updated_at: "2026-12-16T11:00:00Z",
  ...overrides,
});

export const page = (items: unknown[], next_cursor: string | null = null) => ({ items, limit: 50, next_cursor });

export const error = (code: string) => ({ error: { code, message: "Synthetic message.", request_id: "req-synthetic" } });

export const profile = {
  profile_id: "synthetic-netflow", revision: 2, status: "approved", vendor: "Example", product: "Flow",
  event_family: "network_traffic", native_event_type: "flow", native_format: "json", field_count: 12,
  synthetic: true, limitations: ["synthetic only"], content_digest: "a".repeat(64),
};
export const candidateProfile = { ...profile, revision: 3, status: "candidate" };
export const mapping = {
  mapping_id: "synthetic-netflow-ocsf", revision: 1, status: "candidate", profile_id: "synthetic-netflow",
  profile_revision: 2, target_schema: "ocsf", target_version: "1.10.0", target_class: "network_activity",
  field_mapping_count: 9, unmapped_native_path_count: 3, synthetic: true, limitations: [], content_digest: "b".repeat(64),
};
export const evidence = {
  evidence_id: EVIDENCE_A, job_id: JOB_A, kind: "query_result_summary", version: 1, classification: "confidential",
  retention_class: "eval_30d", legal_hold: false, redaction_state: "redacted", redaction_ruleset: "eval-default-v1",
  redactions: [
    { path: "/records/0/src_ip", transform: "mask", classification: "confidential" },
    { path: "/records/0/user", transform: "drop", classification: "restricted" },
  ],
  content: { records: [{ src_ip: "[masked]", note: HOSTILE }] },
  content_digest: "c".repeat(64), record_digest: "d".repeat(64), schema_version: "1", profile_version: "2",
  mapping_version: "1", source_ref: "fixture:network-sample", window_start: "2026-12-16T00:00:00Z",
  window_end: "2026-12-16T01:00:00Z", sealed_at: "2026-12-16T01:05:00Z", supersedes_id: null,
};
export const job = {
  job_id: JOB_A, job_type: "fixture_query", status: "succeeded", attempt_count: 1, max_attempts: 2, error_code: null,
  created_at: "2026-12-16T00:00:00Z", updated_at: "2026-12-16T00:01:00Z", deadline_at: "2026-12-16T01:00:00Z",
  result_summary: {
    state: "partial", query_ref: "q-1", returned_count: 0, returned_bytes: 0, matched_count: null,
    supports_no_matches: false, partial_reasons: ["source_partial"], warnings: ["match_count_unknown"], reason: null,
    earliest_event_at: null, latest_event_at: null, retrieved_at: "2026-12-16T00:01:00Z", result_sha256: "e".repeat(64),
  },
};
export const tactic = { id: "TA0002", name: "Execution", shortname: "execution", order: 3, url: "https://attack.mitre.org/tactics/TA0002/" };
export const technique = {
  id: "T1059", name: "Command and Scripting Interpreter", is_subtechnique: false, parent_id: null,
  tactics: ["execution"], platforms: ["Linux", "Windows"], deprecated: false, revoked: false, revoked_by: null,
  url: "https://attack.mitre.org/techniques/T1059/",
};
export const useCase = {
  use_case_id: "uc-synthetic-auth-burst", version: "1.0.0", revision: 1, status: "candidate",
  title: "Synthetic authentication burst", objective: "Observe repeated failed sign-ins.",
  event_families: ["authentication"], environments: ["identity_provider"], techniques: ["T1110"],
  limitations: ["requirement only"], content_digest: "f".repeat(64),
};
export const framework = {
  framework: "nist-csf-2.0", title: "NIST Cybersecurity Framework", version: "2.0", control_count: 106,
  rights_status: "public domain (US)", source_url: "https://example.invalid/csf", certification_claim: false,
};
export const control = { framework: "nist-csf-2.0", id: "GV.OC-01", kind: "subcategory", parent: "GV.OC", title: "Synthetic outcome text", withdrawn: false, withdrawn_to: [] };
export const definition = {
  definition_id: "synthetic-triage-agent", kind: "agent", version: "0.1.0", revision: 1, review_status: "draft",
  owner_id: "owner-a", description: HOSTILE, content_digest: "1".repeat(64), risk_tier: "moderate", role: null,
};

export type Reply = [number, unknown];

/** Fake fetch keyed by pathname; records every requested URL. */
export function fakeFetch(routes: Record<string, Reply | ((url: URL) => Reply)>) {
  const calls: string[] = [];
  const impl = vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    calls.push(`${url.pathname}${url.search}`);
    const route = routes[url.pathname];
    const [status, body] = route === undefined ? [404, error("not_found")] : typeof route === "function" ? route(url) : route;
    return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  });
  return { impl: impl as unknown as typeof fetch, calls };
}

/* ENG-032B AI assurance and cases fixtures (synthetic). */
export const ASSET_A = "81000000-0000-4000-8000-00000000000a";
export const ASSET_B = "81000000-0000-4000-8000-00000000000b";
export const CASE_A = "91000000-0000-4000-8000-00000000000a";
export const CASE_B = "91000000-0000-4000-8000-00000000000b";

export const frameworks = {
  register_version: "2026.12-1",
  retrieved_on: "2026-12-15",
  conformance: "not_assessed",
  statement: "Mapping only; no conformance is assessed.",
  items: [
    {
      framework_id: "synthetic-ai-rmf", document_id: "doc-1", title: "Synthetic AI risk framework", publisher: "Example body",
      edition: "1.0", status: "final", released_on: "2026-01-01", handling: "metadata_only", mappable: true,
      official_url: "https://example.invalid/ai-rmf", conformance: "not_assessed",
    },
    {
      framework_id: "synthetic-draft", document_id: "doc-2", title: "Synthetic draft profile", publisher: "Example body",
      edition: "0.1", status: "draft", released_on: "2026-06-01", handling: "link_only", mappable: false,
      official_url: "https://example.invalid/draft", conformance: "not_assessed",
    },
  ],
};

export const asset = (overrides: Record<string, unknown> = {}) => ({
  asset_id: ASSET_A, display_name: "Synthetic triage assistant", kind: "agent", lifecycle: "evaluation",
  inventory_state: "declared", risk_tier: "moderate", owner_ref: null, data_classes: ["internal"],
  agent_definition_ids: ["synthetic-triage-agent"], tool_definition_ids: ["synthetic-lookup"], unknowns: ["model_version"],
  relations: [{ kind: "uses_model", target: "model-x" }],
  ...overrides,
});

export const inventory = {
  tenant_id: "tenant-a", population_complete: false, assets: [asset(), asset({ asset_id: ASSET_B.replace("b", "c"), display_name: HOSTILE, inventory_state: "unknown", risk_tier: "unknown" })],
  agents: { "synthetic-triage-agent": "draft" }, models: { "model-x": "declared" }, memory_stores: {},
  agent_tools: { "synthetic-triage-agent": { "synthetic-lookup": "gated" } }, gated_tools: ["synthetic-lookup"],
  unknown_models: ["model-y"], unknown_memory_stores: [], unresolved_agents: [], unresolved_tools: ["tool-z"],
};

export const coverage = {
  tenant_id: "tenant-a", evaluator: "ai-coverage-v1", records_assessed: 10, accepted: 8, rejected: 1, quarantined: 1, scope_note: null,
  dimensions: [
    {
      dimension: "identity", declared: 4, expected: 4, observed: { numerator: 4, denominator: 4, percent: "100" },
      population_known: true, population_reason: "inventory_complete", all_expected_observed: true, defects: 0,
      observed_ids: ["a", "b", "c", "d"], not_observed_ids: [], unknown_ids: [], unreconciled_ids: [],
    },
    {
      dimension: "model", declared: 2, expected: null, observed: { numerator: 1, denominator: null, percent: null },
      population_known: false, population_reason: "inventory_has_unknowns", all_expected_observed: false, defects: 1,
      observed_ids: ["m1"], not_observed_ids: ["m2"], unknown_ids: ["model-y"], unreconciled_ids: [],
    },
  ],
};

export const frameworkEvidence = {
  tenant_id: "tenant-a", use_case_id: "a1000000-0000-4000-8000-000000000001", mapping_id: "synthetic-ai-mapping",
  mapping_version: "1.0.0", mapping_revision: 1, mapping_review_status: "candidate", mapping_eligible: false,
  mapping_digest: "2".repeat(64), register_version: "2026.12-1", evaluated_at: "2026-12-16T00:00:00Z",
  use_case_fully_linked: false, missing_links: ["approval evidence"], conformance: "not_assessed",
  disclaimer: "Evidence links only. This is not a conformance assessment.", statement: null,
  requirements: [
    {
      framework_id: "synthetic-ai-rmf", framework_status: "final", identifier: "GOV-1", requirement: "Synthetic governance outcome",
      evidence_state: "linked", evidence_ids: ["ev-1"], expected_evidence_types: ["inventory_snapshot"], mapping_entry_ids: ["m-1"],
      not_assessed_reason: "mapping is a candidate", conformance: "not_assessed",
    },
  ],
};

export const caseSummary = (overrides: Record<string, unknown> = {}) => ({
  case_id: CASE_A, title: "Synthetic authentication burst", severity: "high", status: "investigating", created_at: "2026-12-16T09:00:00Z",
  ...overrides,
});

export const caseDetail = (redacted = false) => ({
  case_id: CASE_A,
  redacted,
  index: {},
  document: {
    format: "cdos-case/1",
    case: { title: "Synthetic authentication burst", severity: "high", status: "investigating", owner_label: redacted ? "[masked]" : "SOC tier 2" },
    alerts: [{ use_case_id: "uc-1", use_case_version: "1.0.0", technique_id: "T1110", severity: "high", title: HOSTILE, observed_at: "2026-12-16T08:00:00Z", evidence_digests: [] }],
    findings: ["finding-1"],
    evidence: ["3".repeat(64)],
    verdicts: [
      { ordinal: 1, determination: "benign", confidence: "low", rationale_summary: "Synthetic rationale", evidence_digests: [], author_kind: "agent", agent: "synthetic-triage-agent", author: "x", state: "proposed", reviewer: null },
    ],
    answers: [],
  },
});

export const timeline = [
  { sequence: 1, kind: "case_opened", actor_kind: "human", actor: "analyst-a", value: null, ref: null },
  { sequence: 2, kind: "owner_assigned", actor_kind: "human", actor: "analyst-a", value: "[masked]", ref: null },
  { sequence: 3, kind: "verdict_proposed", actor_kind: "agent", actor: null, value: "benign", ref: "verdict:1" },
];

/* ENG-023g source health fixtures (synthetic). */
const AXES = (overrides: Record<string, [string, string]> = {}) =>
  Object.entries({
    documented: ["yes", "profile_approved"],
    applicable: ["unknown", "eligibility_unknown"],
    configured: ["yes", "binding_present"],
    accessible: ["yes", "query_complete"],
    observed: ["yes", "matches_in_scope"],
    adequate: ["no", "quarantined_events"],
    tested: ["unknown", "no_test_evidence"],
    ...overrides,
  }).map(([name, [state, reason]]) => ({ name, state, reason }));

export const health = (overrides: Record<string, unknown> = {}) => ({
  source_id: SOURCE_A,
  evidence_id: EVIDENCE_A,
  record_digest: "a".repeat(64),
  content_digest: "b".repeat(64),
  sealed_at: "2026-12-16T00:00:00Z",
  classification: "internal",
  integrity_verified: true,
  event_family: "network_traffic",
  window_start: "2026-12-15T00:00:00Z",
  window_end: "2026-12-16T00:00:00Z",
  reference_time: "2026-12-16T00:00:00Z",
  axes: AXES(),
  result_state: "complete",
  partial_reasons: [],
  unobserved_reason: null,
  events_assessed: 7,
  events_accepted: 5,
  events_quarantined: 2,
  first_seen: "2026-12-15T01:00:00Z",
  last_seen: "2026-12-15T23:00:00Z",
  required_present: { numerator: 47, denominator: 49, percent: "95.92" },
  field_classes: [{ path: "event_time", conditionality: "required", rule_mode: null, counts: { present_valid: 5, invalid_value: 2 } }],
  event_time_classes: { valid: 5, invalid: 1, ambiguous_tz: 1 },
  time_flags: { late: 1, duplicate: 1 },
  owner: { status: "unassigned", owner_id: null },
  versions: { profile_id: "synthetic-profile", profile_revision: 2, profile_digest: "c".repeat(64), evaluator: "eng021-health-2" },
  limitations: ["Field completeness and time quality are measured over returned sample rows only; no population inference."],
  ...overrides,
});

export const partialHealth = () =>
  health({
    source_id: SOURCE_B,
    result_state: "partial",
    partial_reasons: ["row_limit"],
    axes: AXES({ accessible: ["yes", "query_partial"], adequate: ["unknown", "query_partial"] }),
  });

export const healthPage = (items: unknown[], withheld = 0, next_cursor: string | null = null) => ({ ...page(items, next_cursor), withheld_above_clearance: withheld });
