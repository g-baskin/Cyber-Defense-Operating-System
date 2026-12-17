/**
 * Hand-written types for the read-only /api/v1 workspace contract (docs/api/openapi-v1.json,
 * ENG-023a). Every value is untrusted server data and is rendered as text.
 */

export type Classification = "public" | "internal" | "confidential" | "restricted";
export type CatalogReviewStatus = "candidate" | "approved" | "rejected" | "superseded" | "retired";
export type AgentReviewStatus = "draft" | "validated" | "approved" | "retired";
export type EventFamily = "network_traffic" | "authentication" | "cloud_audit" | "ai_operation";
export type ControlFramework = "nist-csf-2.0" | "nist-sp800-53-r5";

export interface Page<T> {
  items: T[];
  limit: number;
  next_cursor: string | null;
  /** Health lists only: assessments above the caller's evidence clearance, withheld and counted. */
  withheld_above_clearance?: number;
}

export interface SourceView {
  source_id: string;
  display_name: string;
  connector_id: string;
  capability_version: string;
  environment: string;
  profile_id: string;
  profile_revision: number;
  source_format: string;
  origin: string;
  resolution: string;
  eligibility: string;
  eligibility_reason: string;
  owner_status: string;
  owner_id: string | null;
  has_resolution_evidence: boolean;
  created_at: string;
  updated_at: string;
}

export interface OwnerHistoryView {
  sequence: number;
  action: string;
  owner_id: string | null;
  actor_id: string;
  recorded_at: string;
}

export interface ProfileSummary {
  profile_id: string;
  revision: number;
  status: string;
  vendor: string;
  product: string;
  event_family: string;
  native_event_type: string;
  native_format: string;
  field_count: number;
  synthetic: boolean;
  limitations: string[];
  content_digest: string;
}

export interface MappingSummary {
  mapping_id: string;
  revision: number;
  status: string;
  profile_id: string;
  profile_revision: number;
  target_schema: string;
  target_version: string;
  target_class: string;
  field_mapping_count: number;
  unmapped_native_path_count: number;
  synthetic: boolean;
  limitations: string[];
  content_digest: string;
}

export interface RedactionView {
  path: string;
  transform: string;
  classification: string;
}

export interface EvidenceView {
  evidence_id: string;
  job_id: string;
  kind: string;
  version: number;
  classification: string;
  retention_class: string;
  legal_hold: boolean;
  redaction_state: string;
  redaction_ruleset: string | null;
  redactions: RedactionView[];
  content: Record<string, unknown>;
  content_digest: string;
  record_digest: string;
  schema_version: string;
  profile_version: string;
  mapping_version: string;
  source_ref: string;
  window_start: string;
  window_end: string;
  sealed_at: string;
  supersedes_id: string | null;
}

export interface QueryResultSummary {
  state: string;
  query_ref: string;
  returned_count: number;
  returned_bytes: number;
  matched_count: number | null;
  supports_no_matches: boolean;
  partial_reasons: string[];
  warnings: string[];
  reason: string | null;
  earliest_event_at: string | null;
  latest_event_at: string | null;
  retrieved_at: string | null;
  result_sha256: string;
}

export interface JobSummaryView {
  job_id: string;
  job_type: string;
  status: string;
  attempt_count: number;
  max_attempts: number;
  error_code: string | null;
  result_summary: QueryResultSummary | null;
  created_at: string;
  updated_at: string;
  deadline_at: string;
}

export interface TacticView {
  id: string;
  name: string;
  shortname: string;
  order: number;
  url: string;
}

export interface TechniqueView {
  id: string;
  name: string;
  is_subtechnique: boolean;
  parent_id: string | null;
  tactics: string[];
  platforms: string[];
  deprecated: boolean;
  revoked: boolean;
  revoked_by: string | null;
  url: string;
}

export interface UseCaseSummary {
  use_case_id: string;
  version: string;
  revision: number;
  status: string;
  title: string;
  objective: string;
  event_families: string[];
  environments: string[];
  techniques: string[];
  limitations: string[];
  content_digest: string;
}

export interface FrameworkView {
  framework: string;
  title: string;
  version: string;
  control_count: number;
  rights_status: string;
  source_url: string;
  certification_claim: boolean;
}

export interface ControlView {
  framework: string;
  id: string;
  kind: string;
  parent: string | null;
  title: string;
  withdrawn: boolean;
  withdrawn_to: string[];
}

export interface DefinitionView {
  definition_id: string;
  kind: string;
  version: string;
  revision: number;
  review_status: string;
  owner_id: string;
  description: string;
  content_digest: string;
  execution_enabled: boolean;
  risk_tier: string | null;
  role: string | null;
}

/** Closed filter values, from the OpenAPI enums. */
export const FILTERS = {
  eligibility: ["eligible", "ineligible", "unknown"],
  owner_status: ["assigned", "unassigned"],
  resolution: ["resolved", "ambiguous", "duplicate_candidate", "unknown"],
  source_format: ["json", "csv", "syslog", "key_value"],
  catalog_status: ["candidate", "approved", "rejected", "superseded", "retired"],
  agent_status: ["draft", "validated", "approved", "retired"],
  agent_kind: ["tool", "skill", "agent"],
  event_family: ["network_traffic", "authentication", "cloud_audit", "ai_operation"],
  framework: ["nist-csf-2.0", "nist-sp800-53-r5"],
  control_kind: ["function", "category", "subcategory", "family", "control", "enhancement"],
} as const;

/* ENG-032 /api/v1/ai: read-only AI assurance. Every framework view is conformance "not_assessed". */

export interface FrameworkSourceView {
  framework_id: string;
  document_id: string;
  title: string;
  publisher: string;
  edition: string;
  status: string;
  released_on: string;
  handling: string;
  mappable: boolean;
  official_url: string;
  conformance: "not_assessed";
}

export interface FrameworkRegisterView {
  register_version: string;
  retrieved_on: string;
  items: FrameworkSourceView[];
  statement: string | null;
  conformance: "not_assessed";
}

export interface AssetView {
  asset_id: string;
  display_name: string;
  kind: string;
  lifecycle: string;
  inventory_state: string;
  risk_tier: string;
  owner_ref: string | null;
  data_classes: string[];
  agent_definition_ids: string[];
  tool_definition_ids: string[];
  unknowns: string[];
  relations: Record<string, string>[];
}

export interface InventoryView {
  tenant_id: string;
  population_complete: boolean;
  assets: AssetView[];
  agents: Record<string, string>;
  models: Record<string, string>;
  memory_stores: Record<string, string>;
  agent_tools: Record<string, Record<string, string>>;
  gated_tools: string[];
  unknown_models: string[];
  unknown_memory_stores: string[];
  unresolved_agents: string[];
  unresolved_tools: string[];
}

export interface Ratio {
  numerator: number;
  denominator: number | null;
  percent: string | null;
}

export interface DimensionCoverage {
  dimension: string;
  declared: number;
  expected: number | null;
  observed: Ratio;
  population_known: boolean;
  population_reason: string;
  all_expected_observed: boolean;
  defects: number;
  observed_ids: string[];
  not_observed_ids: string[];
  unknown_ids: string[];
  unreconciled_ids: string[];
}

export interface CoverageView {
  tenant_id: string;
  evaluator: string;
  records_assessed: number;
  accepted: number;
  rejected: number;
  quarantined: number;
  dimensions: DimensionCoverage[];
  scope_note: string | null;
}

export interface RequirementEvidenceView {
  framework_id: string;
  framework_status: string;
  identifier: string;
  requirement: string;
  evidence_state: string;
  evidence_ids: string[];
  expected_evidence_types: string[];
  mapping_entry_ids: string[];
  not_assessed_reason: string | null;
  conformance: "not_assessed";
}

export interface FrameworkEvidenceView {
  tenant_id: string;
  use_case_id: string;
  mapping_id: string;
  mapping_version: string;
  mapping_revision: number;
  mapping_review_status: string;
  mapping_eligible: boolean;
  mapping_digest: string;
  register_version: string;
  evaluated_at: string;
  use_case_fully_linked: boolean;
  missing_links: string[];
  requirements: RequirementEvidenceView[];
  disclaimer: string;
  statement: string | null;
  conformance: "not_assessed";
}

/* ENG-036b /api/v1/cases (read endpoints only; checked against docs/api/openapi-v1.json). */

export interface CaseSummaryView {
  case_id: string;
  title: string;
  severity: string;
  status: string;
  created_at: string;
}

/** Untrusted, possibly redacted case document; fields are read defensively. */
export interface CaseDetailView {
  case_id: string;
  redacted: boolean;
  document: Record<string, unknown>;
}

export interface TimelineItemView {
  sequence: number;
  kind: string;
  actor_kind: string;
  actor: string | null;
  value: string | null;
  ref: string | null;
}

export const CASE_FILTERS = {
  severity: ["low", "medium", "high", "critical"],
  status: ["open", "investigating", "closed"],
} as const;

/* ENG-023d /api/v1/health/sources: latest sealed health assessment per source (read-only). */

export interface HealthAxisView {
  name: string;
  state: string;
  reason: string;
}

export interface FieldClassView {
  path: string;
  conditionality: string;
  rule_mode: string | null;
  counts: Record<string, number>;
}

export interface HealthView {
  source_id: string;
  evidence_id: string;
  record_digest: string;
  content_digest: string;
  sealed_at: string;
  classification: string;
  /** Absent means the server did not report it; never shown as verified. */
  integrity_verified: boolean | null;
  event_family: string | null;
  window_start: string;
  window_end: string;
  reference_time: string;
  axes: HealthAxisView[];
  /** Null means the source was not observed in the window. */
  result_state: string | null;
  partial_reasons: string[];
  unobserved_reason: string | null;
  events_assessed: number | null;
  events_accepted: number | null;
  events_quarantined: number | null;
  first_seen: string | null;
  last_seen: string | null;
  required_present: Ratio | null;
  field_classes: FieldClassView[];
  event_time_classes: Record<string, number>;
  time_flags: Record<string, number>;
  owner: { status: string; owner_id: string | null };
  versions: Record<string, string | number>;
  limitations: string[];
}

export const HEALTH_FILTERS = {
  result_state: ["complete", "partial", "unobserved"],
  owner_status: ["assigned", "unassigned"],
} as const;
