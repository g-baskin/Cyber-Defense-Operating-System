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
