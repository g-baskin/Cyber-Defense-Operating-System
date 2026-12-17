/** Minimal runtime shape checks for untrusted JSON. */

type Kind = "s" | "n" | "b" | "o" | "s[]" | "s?" | "n?" | "o?" | "a";
export type Spec = Record<string, Kind>;

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function matches(kind: Kind, value: unknown): boolean {
  switch (kind) {
    case "s":
      return typeof value === "string";
    case "n":
      return typeof value === "number" && Number.isFinite(value);
    case "b":
      return typeof value === "boolean";
    case "o":
      return isObject(value);
    case "a":
      return Array.isArray(value);
    case "s[]":
      return Array.isArray(value) && value.every((item) => typeof item === "string");
    case "s?":
      return value === null || value === undefined || typeof value === "string";
    case "n?":
      return value === null || value === undefined || (typeof value === "number" && Number.isFinite(value));
    case "o?":
      return value === null || value === undefined || isObject(value);
  }
}

/** True when every key in the spec has the declared kind. Optional kinds may be absent. */
export function hasShape(value: unknown, spec: Spec): value is Record<string, unknown> {
  if (!isObject(value)) return false;
  return Object.entries(spec).every(([key, kind]) => matches(kind, value[key]));
}

export const SPECS = {
  source: {
    source_id: "s", display_name: "s", connector_id: "s", capability_version: "s", environment: "s",
    profile_id: "s", profile_revision: "n", source_format: "s", origin: "s", resolution: "s",
    eligibility: "s", eligibility_reason: "s", owner_status: "s", owner_id: "s?",
    has_resolution_evidence: "b", created_at: "s", updated_at: "s",
  },
  ownerHistory: { sequence: "n", action: "s", owner_id: "s?", actor_id: "s", recorded_at: "s" },
  profile: {
    profile_id: "s", revision: "n", status: "s", vendor: "s", product: "s", event_family: "s",
    native_event_type: "s", native_format: "s", field_count: "n", synthetic: "b",
    limitations: "s[]", content_digest: "s",
  },
  mapping: {
    mapping_id: "s", revision: "n", status: "s", profile_id: "s", profile_revision: "n",
    target_schema: "s", target_version: "s", target_class: "s", field_mapping_count: "n",
    unmapped_native_path_count: "n", synthetic: "b", limitations: "s[]", content_digest: "s",
  },
  evidence: {
    evidence_id: "s", job_id: "s", kind: "s", version: "n", classification: "s",
    retention_class: "s", legal_hold: "b", redaction_state: "s", redaction_ruleset: "s?",
    redactions: "a", content: "o", content_digest: "s", record_digest: "s", schema_version: "s",
    profile_version: "s", mapping_version: "s", source_ref: "s", window_start: "s",
    window_end: "s", sealed_at: "s", supersedes_id: "s?",
  },
  redaction: { path: "s", transform: "s", classification: "s" },
  job: {
    job_id: "s", job_type: "s", status: "s", attempt_count: "n", max_attempts: "n",
    error_code: "s?", result_summary: "o?", created_at: "s", updated_at: "s", deadline_at: "s",
  },
  querySummary: {
    state: "s", query_ref: "s", returned_count: "n", returned_bytes: "n", matched_count: "n?",
    supports_no_matches: "b", reason: "s?", earliest_event_at: "s?", latest_event_at: "s?",
    retrieved_at: "s?", result_sha256: "s",
  },
  tactic: { id: "s", name: "s", shortname: "s", order: "n", url: "s" },
  technique: {
    id: "s", name: "s", is_subtechnique: "b", parent_id: "s?", tactics: "s[]", platforms: "s[]",
    deprecated: "b", revoked: "b", revoked_by: "s?", url: "s",
  },
  useCase: {
    use_case_id: "s", version: "s", revision: "n", status: "s", title: "s", objective: "s",
    event_families: "s[]", environments: "s[]", techniques: "s[]", limitations: "s[]",
    content_digest: "s",
  },
  framework: {
    framework: "s", title: "s", version: "s", control_count: "n", rights_status: "s",
    source_url: "s",
  },
  control: {
    framework: "s", id: "s", kind: "s", parent: "s?", title: "s", withdrawn: "b",
    withdrawn_to: "s[]",
  },
  definition: {
    definition_id: "s", kind: "s", version: "s", revision: "n", review_status: "s",
    owner_id: "s", description: "s", content_digest: "s", risk_tier: "s?", role: "s?",
  },
  frameworkSource: {
    framework_id: "s", document_id: "s", title: "s", publisher: "s", edition: "s", status: "s",
    released_on: "s", handling: "s", mappable: "b", official_url: "s",
  },
  frameworkRegister: { register_version: "s", retrieved_on: "s", items: "a", statement: "s?" },
  asset: {
    asset_id: "s", display_name: "s", kind: "s", lifecycle: "s", inventory_state: "s",
    risk_tier: "s", owner_ref: "s?", data_classes: "s[]", agent_definition_ids: "s[]",
    tool_definition_ids: "s[]", unknowns: "s[]", relations: "a",
  },
  inventory: {
    tenant_id: "s", population_complete: "b", assets: "a", agents: "o", models: "o",
    memory_stores: "o", agent_tools: "o", gated_tools: "s[]", unknown_models: "s[]",
    unknown_memory_stores: "s[]", unresolved_agents: "s[]", unresolved_tools: "s[]",
  },
  ratio: { numerator: "n", denominator: "n?", percent: "s?" },
  dimension: {
    dimension: "s", declared: "n", expected: "n?", observed: "o", population_known: "b",
    population_reason: "s", all_expected_observed: "b", defects: "n", observed_ids: "s[]",
    not_observed_ids: "s[]", unknown_ids: "s[]", unreconciled_ids: "s[]",
  },
  coverage: {
    tenant_id: "s", evaluator: "s", records_assessed: "n", accepted: "n", rejected: "n",
    quarantined: "n", dimensions: "a", scope_note: "s?",
  },
  requirementEvidence: {
    framework_id: "s", framework_status: "s", identifier: "s", requirement: "s",
    evidence_state: "s", evidence_ids: "s[]", expected_evidence_types: "s[]",
    mapping_entry_ids: "s[]", not_assessed_reason: "s?",
  },
  frameworkEvidence: {
    tenant_id: "s", use_case_id: "s", mapping_id: "s", mapping_version: "s",
    mapping_revision: "n", mapping_review_status: "s", mapping_eligible: "b",
    mapping_digest: "s", register_version: "s", evaluated_at: "s", use_case_fully_linked: "b",
    missing_links: "s[]", requirements: "a", disclaimer: "s", statement: "s?",
  },
  caseSummary: { case_id: "s", title: "s", severity: "s", status: "s", created_at: "s" },
  caseDetail: { case_id: "s", redacted: "b", document: "o" },
  timeline: { sequence: "n", kind: "s", actor_kind: "s", actor: "s?", value: "s?", ref: "s?" },
  health: {
    source_id: "s", evidence_id: "s", record_digest: "s", content_digest: "s", sealed_at: "s",
    classification: "s", event_family: "s?", window_start: "s", window_end: "s",
    reference_time: "s", axes: "a", result_state: "s?", partial_reasons: "s[]",
    unobserved_reason: "s?", events_assessed: "n?", events_accepted: "n?",
    events_quarantined: "n?", first_seen: "s?", last_seen: "s?", required_present: "o?",
    field_classes: "a", event_time_classes: "o", time_flags: "o", owner: "o", versions: "o",
    limitations: "s[]",
  },
  healthAxis: { name: "s", state: "s", reason: "s" },
  fieldClass: { path: "s", conditionality: "s", rule_mode: "s?", counts: "o" },
  healthOwner: { status: "s", owner_id: "s?" },
} satisfies Record<string, Spec>;
