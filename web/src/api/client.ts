/**
 * Typed client for the CDOS /api/v1 contract.
 *
 * Trust boundary: everything returned by the server is untrusted text. The client validates
 * shapes, maps error codes to a closed set and never interprets server text as markup.
 * The bearer token lives only in a TokenStore instance (memory); it is never persisted.
 */

import { hasShape, isObject as isPlainObject, SPECS, type Spec } from "./shape";
import type {
  AssetView,
  CaseDetailView,
  CaseSummaryView,
  CoverageView,
  DimensionCoverage,
  FrameworkEvidenceView,
  FrameworkRegisterView,
  FrameworkSourceView,
  InventoryView,
  RequirementEvidenceView,
  TimelineItemView,
  ControlView,
  DefinitionView,
  EvidenceView,
  FieldClassView,
  FrameworkView,
  HealthAxisView,
  HealthView,
  JobSummaryView,
  MappingSummary,
  OwnerHistoryView,
  Page,
  ProfileSummary,
  QueryResultSummary,
  Ratio,
  RedactionView,
  SourceView,
  TacticView,
  TechniqueView,
  UseCaseSummary,
} from "./types";

export const KNOWN_ERROR_CODES = [
  "identity_missing",
  "identity_invalid",
  "identity_expired",
  "identity_revoked",
  "identity_unavailable",
  "purpose_not_allowed",
  "authorization_denied",
  "audit_unavailable",
  "operation_failed",
  "invalid_request",
  "not_found",
  "invalid_filter",
  "invalid_cursor",
  "invalid_page_size",
  "service_unavailable",
  "request_too_large",
  "unsupported_media_type",
] as const;

/** Codes produced by the client itself when no valid server error body exists. */
export const CLIENT_ERROR_CODES = [
  "network_error",
  "invalid_response",
  "unknown_error",
] as const;

export type ServerErrorCode = (typeof KNOWN_ERROR_CODES)[number];
export type ClientErrorCode = (typeof CLIENT_ERROR_CODES)[number];
export type ApiErrorCode = ServerErrorCode | ClientErrorCode;

const ERROR_SUMMARIES: Record<ApiErrorCode, string> = {
  identity_missing: "Sign in is required.",
  identity_invalid: "The token was not accepted.",
  identity_expired: "The session has expired. Sign in again.",
  identity_revoked: "The session was revoked. Sign in again.",
  identity_unavailable: "The identity service is unavailable.",
  purpose_not_allowed: "This purpose is not authorized for your membership.",
  authorization_denied: "You are not authorized for this operation.",
  audit_unavailable: "Protected audit is unavailable, so the request was not completed.",
  operation_failed: "The operation failed.",
  invalid_request: "The request was not valid.",
  not_found: "Not found. Nothing with this identifier is visible to you.",
  invalid_filter: "A filter value was not accepted.",
  invalid_cursor: "The page position is no longer valid. Start again from the first page.",
  invalid_page_size: "The page size was not accepted.",
  service_unavailable: "This service is not available in this deployment.",
  request_too_large: "The request was too large.",
  unsupported_media_type: "The request format was not accepted.",
  network_error: "The API could not be reached.",
  invalid_response: "The API returned an unexpected response.",
  unknown_error: "The API returned an unrecognised error.",
};

export function errorSummary(code: ApiErrorCode): string {
  return ERROR_SUMMARIES[code];
}

export function isServerErrorCode(value: unknown): value is ServerErrorCode {
  return typeof value === "string" && (KNOWN_ERROR_CODES as readonly string[]).includes(value);
}

export class ApiError extends Error {
  readonly code: ApiErrorCode;
  readonly status: number | null;
  readonly requestId: string | null;
  /** Server-provided message: untrusted, display as text only. */
  readonly serverMessage: string | null;

  constructor(
    code: ApiErrorCode,
    status: number | null,
    requestId: string | null = null,
    serverMessage: string | null = null,
  ) {
    super(errorSummary(code));
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.requestId = requestId;
    this.serverMessage = serverMessage;
  }
}

/** Holds the development bearer token in memory only. */
export class TokenStore {
  #token: string | null = null;

  get(): string | null {
    return this.#token;
  }

  set(token: string): void {
    const trimmed = token.trim();
    if (trimmed === "" || /\s/.test(trimmed)) {
      throw new ApiError("identity_invalid", null);
    }
    this.#token = trimmed;
  }

  clear(): void {
    this.#token = null;
  }
}

export interface Capabilities {
  version: string;
  mode: string;
  external_model_enabled: boolean;
  source_write_enabled: boolean;
  live_connectors_enabled: boolean;
}

export interface WhoAmI {
  actor_id: string;
  tenant_id: string;
  roles: string[];
  purpose: string;
  request_id: string;
  expires_at: string;
}

type Record_ = Record<string, unknown>;

function isObject(value: unknown): value is Record_ {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isString(value: unknown): value is string {
  return typeof value === "string";
}

function parseCapabilities(value: unknown): Capabilities | null {
  if (!isObject(value)) return null;
  const { version, mode, external_model_enabled, source_write_enabled, live_connectors_enabled } =
    value;
  if (
    !isString(version) ||
    !isString(mode) ||
    typeof external_model_enabled !== "boolean" ||
    typeof source_write_enabled !== "boolean" ||
    typeof live_connectors_enabled !== "boolean"
  ) {
    return null;
  }
  return { version, mode, external_model_enabled, source_write_enabled, live_connectors_enabled };
}

function parseWhoAmI(value: unknown): WhoAmI | null {
  if (!isObject(value)) return null;
  const { actor_id, tenant_id, roles, purpose, request_id, expires_at } = value;
  if (
    !isString(actor_id) ||
    !isString(tenant_id) ||
    !Array.isArray(roles) ||
    !roles.every(isString) ||
    !isString(purpose) ||
    !isString(request_id) ||
    !isString(expires_at)
  ) {
    return null;
  }
  return { actor_id, tenant_id, roles: [...roles], purpose, request_id, expires_at };
}

const MAX_SERVER_TEXT = 500;

function boundedText(value: unknown): string | null {
  return isString(value) ? value.slice(0, MAX_SERVER_TEXT) : null;
}

/** Map any non-2xx response body to an ApiError with a code from the closed set. */
export function toApiError(status: number, body: unknown): ApiError {
  if (isObject(body) && isObject(body.error)) {
    const { code, message, request_id } = body.error;
    const mapped: ApiErrorCode = isServerErrorCode(code) ? code : "unknown_error";
    return new ApiError(mapped, status, boundedText(request_id), boundedText(message));
  }
  return new ApiError("invalid_response", status);
}

export interface ApiClientOptions {
  tokens: TokenStore;
  fetchImpl?: typeof fetch;
  /** Same-origin path prefix; absolute URLs are rejected so the token never leaves the origin. */
  basePath?: string;
  /** Called after a 401: the token has already been cleared. */
  onUnauthenticated?: (error: ApiError) => void;
}

export type Query = Record<string, string | number | undefined>;

const SEGMENT = /^[A-Za-z0-9._-]{1,128}$/;

/** Validates an identifier before it is placed in a URL path. */
function segment(value: string): string {
  const trimmed = value.trim();
  if (!SEGMENT.test(trimmed) || trimmed === "." || trimmed === "..") {
    throw new ApiError("invalid_request", null);
  }
  return trimmed;
}

function asPage<T>(item: (value: unknown) => T | null): (value: unknown) => Page<T> | null {
  return (value) => {
    if (!isPlainObject(value) || !Array.isArray(value.items) || typeof value.limit !== "number") {
      return null;
    }
    const cursor = value.next_cursor;
    if (cursor !== undefined && cursor !== null && typeof cursor !== "string") return null;
    const items: T[] = [];
    for (const raw of value.items) {
      const parsed = item(raw);
      if (parsed === null) return null;
      items.push(parsed);
    }
    return { items, limit: value.limit, next_cursor: cursor ?? null };
  };
}

function shaped<T>(spec: Spec, normalize: (value: Record<string, unknown>) => T = (v) => v as T) {
  return (value: unknown): T | null => (hasShape(value, spec) ? normalize(value) : null);
}

const parseSource = shaped<SourceView>(SPECS.source, (v) => ({ ...(v as unknown as SourceView), owner_id: (v.owner_id as string | null | undefined) ?? null }));
const parseOwnerHistory = shaped<OwnerHistoryView>(SPECS.ownerHistory, (v) => ({ ...(v as unknown as OwnerHistoryView), owner_id: (v.owner_id as string | null | undefined) ?? null }));
const parseProfile = shaped<ProfileSummary>(SPECS.profile);
const parseMapping = shaped<MappingSummary>(SPECS.mapping);
const parseTactic = shaped<TacticView>(SPECS.tactic);
const parseTechnique = shaped<TechniqueView>(SPECS.technique, (v) => ({ ...(v as unknown as TechniqueView), parent_id: (v.parent_id as string | null | undefined) ?? null, revoked_by: (v.revoked_by as string | null | undefined) ?? null }));
const parseUseCase = shaped<UseCaseSummary>(SPECS.useCase);
const parseControl = shaped<ControlView>(SPECS.control, (v) => ({ ...(v as unknown as ControlView), parent: (v.parent as string | null | undefined) ?? null }));

function parseFramework(value: unknown): FrameworkView | null {
  if (!hasShape(value, SPECS.framework)) return null;
  const claim = value.certification_claim;
  if (claim !== undefined && typeof claim !== "boolean") return null;
  return { ...(value as unknown as FrameworkView), certification_claim: claim ?? false };
}

function parseDefinition(value: unknown): DefinitionView | null {
  if (!hasShape(value, SPECS.definition)) return null;
  const enabled = value.execution_enabled;
  if (enabled !== undefined && typeof enabled !== "boolean") return null;
  return {
    ...(value as unknown as DefinitionView),
    execution_enabled: enabled ?? false,
    risk_tier: (value.risk_tier as string | null | undefined) ?? null,
    role: (value.role as string | null | undefined) ?? null,
  };
}

/** A map of finite counts, such as field-class or time-flag tallies. */
function countMap(value: unknown): Record<string, number> | null {
  if (!isPlainObject(value)) return null;
  const out: Record<string, number> = {};
  for (const [key, count] of Object.entries(value)) {
    if (typeof count !== "number" || !Number.isFinite(count)) return null;
    out[key] = count;
  }
  return out;
}

function parseHealth(value: unknown): HealthView | null {
  if (!hasShape(value, SPECS.health)) return null;
  const axes: HealthAxisView[] = [];
  for (const raw of value.axes as unknown[]) {
    if (!hasShape(raw, SPECS.healthAxis)) return null;
    axes.push({ name: raw.name as string, state: raw.state as string, reason: raw.reason as string });
  }
  const fieldClasses: FieldClassView[] = [];
  for (const raw of value.field_classes as unknown[]) {
    if (!hasShape(raw, SPECS.fieldClass)) return null;
    const counts = countMap(raw.counts);
    if (counts === null) return null;
    fieldClasses.push({ path: raw.path as string, conditionality: raw.conditionality as string, rule_mode: (raw.rule_mode as string | null | undefined) ?? null, counts });
  }
  const timeClasses = countMap(value.event_time_classes);
  const timeFlags = countMap(value.time_flags);
  const owner = value.owner;
  if (timeClasses === null || timeFlags === null || !hasShape(owner, SPECS.healthOwner)) return null;
  const required = value.required_present;
  if (required !== null && required !== undefined && !hasShape(required, SPECS.ratio)) return null;
  const versions: Record<string, string | number> = {};
  for (const [key, version] of Object.entries(value.versions as Record<string, unknown>)) {
    if (typeof version !== "string" && (typeof version !== "number" || !Number.isFinite(version))) return null;
    versions[key] = version;
  }
  const integrity = value.integrity_verified;
  if (integrity !== undefined && typeof integrity !== "boolean") return null;
  const text = (key: string) => (value[key] as string | null | undefined) ?? null;
  const count = (key: string) => (value[key] as number | null | undefined) ?? null;
  return {
    source_id: value.source_id as string,
    evidence_id: value.evidence_id as string,
    record_digest: value.record_digest as string,
    content_digest: value.content_digest as string,
    sealed_at: value.sealed_at as string,
    classification: value.classification as string,
    integrity_verified: integrity ?? null,
    event_family: text("event_family"),
    window_start: value.window_start as string,
    window_end: value.window_end as string,
    reference_time: value.reference_time as string,
    axes,
    result_state: text("result_state"),
    partial_reasons: value.partial_reasons as string[],
    unobserved_reason: text("unobserved_reason"),
    events_assessed: count("events_assessed"),
    events_accepted: count("events_accepted"),
    events_quarantined: count("events_quarantined"),
    first_seen: text("first_seen"),
    last_seen: text("last_seen"),
    required_present: required === null || required === undefined ? null : ({ ...(required as unknown as Ratio), denominator: (required.denominator as number | null | undefined) ?? null, percent: (required.percent as string | null | undefined) ?? null }),
    field_classes: fieldClasses,
    event_time_classes: timeClasses,
    time_flags: timeFlags,
    owner: { status: owner.status as string, owner_id: (owner.owner_id as string | null | undefined) ?? null },
    versions,
    limitations: value.limitations as string[],
  };
}

function parseHealthPage(value: unknown): Page<HealthView> | null {
  const page = asPage(parseHealth)(value);
  if (page === null || !isPlainObject(value)) return null;
  const withheld = value.withheld_above_clearance;
  if (typeof withheld !== "number" || !Number.isInteger(withheld) || withheld < 0) return null;
  return { ...page, withheld_above_clearance: withheld };
}

function stringList(value: unknown): string[] | null {
  if (value === undefined) return [];
  return Array.isArray(value) && value.every((item) => typeof item === "string") ? value : null;
}

function parseQuerySummary(value: unknown): QueryResultSummary | null {
  if (!hasShape(value, SPECS.querySummary)) return null;
  const partial = stringList(value.partial_reasons);
  const warnings = stringList(value.warnings);
  if (partial === null || warnings === null) return null;
  const nullable = (key: string) => (value[key] as string | number | null | undefined) ?? null;
  return {
    ...(value as unknown as QueryResultSummary),
    partial_reasons: partial,
    warnings,
    matched_count: nullable("matched_count") as number | null,
    reason: nullable("reason") as string | null,
    earliest_event_at: nullable("earliest_event_at") as string | null,
    latest_event_at: nullable("latest_event_at") as string | null,
    retrieved_at: nullable("retrieved_at") as string | null,
  };
}

function parseJob(value: unknown): JobSummaryView | null {
  if (!hasShape(value, SPECS.job)) return null;
  let summary: QueryResultSummary | null = null;
  if (value.result_summary !== null && value.result_summary !== undefined) {
    summary = parseQuerySummary(value.result_summary);
    if (summary === null) return null;
  }
  return {
    ...(value as unknown as JobSummaryView),
    error_code: (value.error_code as string | null | undefined) ?? null,
    result_summary: summary,
  };
}

/* ENG-032 AI assurance and ENG-036b cases. */

const nullable = <T,>(value: unknown): T | null => (value === undefined || value === null ? null : (value as T));

/** Every AI framework view must say "not_assessed" (or omit it, which defaults to that). */
function notAssessed(value: Record<string, unknown>): boolean {
  return value.conformance === undefined || value.conformance === "not_assessed";
}

function stringMap(value: unknown): Record<string, string> | null {
  if (!isPlainObject(value)) return null;
  return Object.values(value).every((item) => typeof item === "string") ? (value as Record<string, string>) : null;
}

function list<T>(values: unknown, parse: (value: unknown) => T | null): T[] | null {
  if (!Array.isArray(values)) return null;
  const out: T[] = [];
  for (const value of values) {
    const parsed = parse(value);
    if (parsed === null) return null;
    out.push(parsed);
  }
  return out;
}

function parseFrameworkSource(value: unknown): FrameworkSourceView | null {
  if (!hasShape(value, SPECS.frameworkSource) || !notAssessed(value)) return null;
  return { ...(value as unknown as FrameworkSourceView), conformance: "not_assessed" };
}

function parseFrameworkRegister(value: unknown): FrameworkRegisterView | null {
  if (!hasShape(value, SPECS.frameworkRegister) || !notAssessed(value)) return null;
  const items = list(value.items, parseFrameworkSource);
  if (items === null) return null;
  return {
    register_version: value.register_version as string,
    retrieved_on: value.retrieved_on as string,
    items,
    statement: nullable<string>(value.statement),
    conformance: "not_assessed",
  };
}

function parseAsset(value: unknown): AssetView | null {
  if (!hasShape(value, SPECS.asset)) return null;
  const relations = list(value.relations, stringMap);
  if (relations === null) return null;
  return { ...(value as unknown as AssetView), owner_ref: nullable<string>(value.owner_ref), relations };
}

function parseInventory(value: unknown): InventoryView | null {
  if (!hasShape(value, SPECS.inventory)) return null;
  const assets = list(value.assets, parseAsset);
  const agents = stringMap(value.agents);
  const models = stringMap(value.models);
  const memory = stringMap(value.memory_stores);
  if (assets === null || agents === null || models === null || memory === null || !isPlainObject(value.agent_tools)) {
    return null;
  }
  const agentTools: Record<string, Record<string, string>> = {};
  for (const [key, tools] of Object.entries(value.agent_tools)) {
    const parsed = stringMap(tools);
    if (parsed === null) return null;
    agentTools[key] = parsed;
  }
  return {
    ...(value as unknown as InventoryView),
    assets,
    agents,
    models,
    memory_stores: memory,
    agent_tools: agentTools,
  };
}

function parseDimension(value: unknown): DimensionCoverage | null {
  if (!hasShape(value, SPECS.dimension) || !hasShape(value.observed, SPECS.ratio)) return null;
  const observed = value.observed as Record<string, unknown>;
  return {
    ...(value as unknown as DimensionCoverage),
    expected: nullable<number>(value.expected),
    observed: {
      numerator: observed.numerator as number,
      denominator: nullable<number>(observed.denominator),
      percent: nullable<string>(observed.percent),
    },
  };
}

function parseCoverage(value: unknown): CoverageView | null {
  if (!hasShape(value, SPECS.coverage)) return null;
  const dimensions = list(value.dimensions, parseDimension);
  if (dimensions === null) return null;
  return { ...(value as unknown as CoverageView), dimensions, scope_note: nullable<string>(value.scope_note) };
}

function parseRequirementEvidence(value: unknown): RequirementEvidenceView | null {
  if (!hasShape(value, SPECS.requirementEvidence) || !notAssessed(value)) return null;
  return {
    ...(value as unknown as RequirementEvidenceView),
    not_assessed_reason: nullable<string>(value.not_assessed_reason),
    conformance: "not_assessed",
  };
}

function parseFrameworkEvidence(value: unknown): FrameworkEvidenceView | null {
  if (!hasShape(value, SPECS.frameworkEvidence) || !notAssessed(value)) return null;
  const requirements = list(value.requirements, parseRequirementEvidence);
  if (requirements === null) return null;
  return {
    ...(value as unknown as FrameworkEvidenceView),
    requirements,
    statement: nullable<string>(value.statement),
    conformance: "not_assessed",
  };
}

const parseCaseSummary = shaped<CaseSummaryView>(SPECS.caseSummary);

function parseCaseDetail(value: unknown): CaseDetailView | null {
  if (!hasShape(value, SPECS.caseDetail)) return null;
  return {
    case_id: value.case_id as string,
    redacted: value.redacted as boolean,
    document: value.document as Record<string, unknown>,
  };
}

const parseTimeline = shaped<TimelineItemView>(SPECS.timeline, (v) => ({
  ...(v as unknown as TimelineItemView),
  actor: nullable<string>(v.actor),
  value: nullable<string>(v.value),
  ref: nullable<string>(v.ref),
}));

function parseEvidence(value: unknown): EvidenceView | null {
  if (!hasShape(value, SPECS.evidence)) return null;
  const redactions: RedactionView[] = [];
  for (const raw of value.redactions as unknown[]) {
    if (!hasShape(raw, SPECS.redaction)) return null;
    redactions.push(raw as unknown as RedactionView);
  }
  return {
    ...(value as unknown as EvidenceView),
    redactions,
    redaction_ruleset: (value.redaction_ruleset as string | null | undefined) ?? null,
    supersedes_id: (value.supersedes_id as string | null | undefined) ?? null,
  };
}

const SAFE_PATH = /^\/(?!\/)[A-Za-z0-9/_\-.]*$/;

export class ApiClient {
  readonly #tokens: TokenStore;
  readonly #fetch: typeof fetch;
  readonly #basePath: string;

  readonly #onUnauthenticated: ((error: ApiError) => void) | undefined;

  constructor({ tokens, fetchImpl, basePath = "/api/v1", onUnauthenticated }: ApiClientOptions) {
    if (!SAFE_PATH.test(basePath) || basePath.includes("..")) {
      throw new Error("basePath must be a same-origin absolute path");
    }
    this.#tokens = tokens;
    this.#fetch = fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.#basePath = basePath.replace(/\/$/, "");
    this.#onUnauthenticated = onUnauthenticated;
  }

  async #get<T>(path: string, parse: (value: unknown) => T | null, query: Query = {}): Promise<T> {
    if (!SAFE_PATH.test(path) || path.includes("..")) {
      throw new Error("path must be a same-origin absolute path");
    }
    const headers = new Headers({ Accept: "application/json" });
    const token = this.#tokens.get();
    if (token !== null) headers.set("Authorization", `Bearer ${token}`);

    let response: Response;
    try {
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined && value !== "") params.set(key, String(value));
      }
      const search = params.size > 0 ? `?${params.toString()}` : "";
      response = await this.#fetch(`${this.#basePath}${path}${search}`, {
        method: "GET",
        headers,
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
      });
    } catch {
      throw new ApiError("network_error", null);
    }

    let body: unknown;
    try {
      body = await response.json();
    } catch {
      body = undefined;
    }
    if (!response.ok) {
      const error = toApiError(response.status, body);
      if (error.status === 401) {
        this.#tokens.clear();
        this.#onUnauthenticated?.(error);
      }
      throw error;
    }
    const parsed = body === undefined ? null : parse(body);
    if (parsed === null) throw new ApiError("invalid_response", response.status);
    return parsed;
  }

  capabilities(): Promise<Capabilities> {
    return this.#get("/system/capabilities", parseCapabilities);
  }

  whoami(): Promise<WhoAmI> {
    return this.#get("/whoami", parseWhoAmI);
  }

  sources(query: Query = {}): Promise<Page<SourceView>> {
    return this.#get("/sources", asPage(parseSource), query);
  }

  async source(id: string): Promise<SourceView> {
    return await this.#get(`/sources/${segment(id)}`, parseSource);
  }

  async ownerHistory(id: string, query: Query = {}): Promise<Page<OwnerHistoryView>> {
    return await this.#get(`/sources/${segment(id)}/owner-history`, asPage(parseOwnerHistory), query);
  }

  profiles(query: Query = {}): Promise<Page<ProfileSummary>> {
    return this.#get("/catalog/profiles", asPage(parseProfile), query);
  }

  mappings(query: Query = {}): Promise<Page<MappingSummary>> {
    return this.#get("/catalog/mappings", asPage(parseMapping), query);
  }

  async evidence(id: string): Promise<EvidenceView> {
    return await this.#get(`/evidence/${segment(id)}`, parseEvidence);
  }

  async job(id: string): Promise<JobSummaryView> {
    return await this.#get(`/jobs/${segment(id)}`, parseJob);
  }

  tactics(query: Query = {}): Promise<Page<TacticView>> {
    return this.#get("/attack/tactics", asPage(parseTactic), query);
  }

  async technique(id: string): Promise<TechniqueView> {
    return await this.#get(`/attack/techniques/${segment(id)}`, parseTechnique);
  }

  useCases(query: Query = {}): Promise<Page<UseCaseSummary>> {
    return this.#get("/detection/usecases", asPage(parseUseCase), query);
  }

  frameworks(query: Query = {}): Promise<Page<FrameworkView>> {
    return this.#get("/compliance/frameworks", asPage(parseFramework), query);
  }

  controls(query: Query = {}): Promise<Page<ControlView>> {
    return this.#get("/compliance/controls", asPage(parseControl), query);
  }

  agents(query: Query = {}): Promise<Page<DefinitionView>> {
    return this.#get("/agents", asPage(parseDefinition), query);
  }

  aiFrameworks(): Promise<FrameworkRegisterView> {
    return this.#get("/ai/frameworks", parseFrameworkRegister);
  }

  aiInventory(): Promise<InventoryView> {
    return this.#get("/ai/inventory", parseInventory);
  }

  async aiAsset(id: string): Promise<AssetView> {
    return await this.#get(`/ai/inventory/assets/${segment(id)}`, parseAsset);
  }

  aiCoverage(): Promise<CoverageView> {
    return this.#get("/ai/coverage", parseCoverage);
  }

  aiFrameworkEvidence(): Promise<FrameworkEvidenceView> {
    return this.#get("/ai/framework-evidence", parseFrameworkEvidence);
  }

  cases(query: Query = {}): Promise<Page<CaseSummaryView>> {
    return this.#get("/cases", asPage(parseCaseSummary), query);
  }

  async caseDetail(id: string): Promise<CaseDetailView> {
    return await this.#get(`/cases/${segment(id)}`, parseCaseDetail);
  }

  async caseTimeline(id: string, query: Query = {}): Promise<Page<TimelineItemView>> {
    return await this.#get(`/cases/${segment(id)}/timeline`, asPage(parseTimeline), query);
  }

  sourceHealth(query: Query = {}): Promise<Page<HealthView>> {
    return this.#get("/health/sources", parseHealthPage, query);
  }

  async sourceHealthOf(id: string): Promise<HealthView> {
    return await this.#get(`/health/sources/${segment(id)}`, parseHealth);
  }
}
