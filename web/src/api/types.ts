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
