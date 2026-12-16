/**
 * Typed client for the CDOS /api/v1 contract.
 *
 * Trust boundary: everything returned by the server is untrusted text. The client validates
 * shapes, maps error codes to a closed set and never interprets server text as markup.
 * The bearer token lives only in a TokenStore instance (memory); it is never persisted.
 */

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
}

const SAFE_PATH = /^\/(?!\/)[A-Za-z0-9/_\-.]*$/;

export class ApiClient {
  readonly #tokens: TokenStore;
  readonly #fetch: typeof fetch;
  readonly #basePath: string;

  constructor({ tokens, fetchImpl, basePath = "/api/v1" }: ApiClientOptions) {
    if (!SAFE_PATH.test(basePath) || basePath.includes("..")) {
      throw new Error("basePath must be a same-origin absolute path");
    }
    this.#tokens = tokens;
    this.#fetch = fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.#basePath = basePath.replace(/\/$/, "");
  }

  async #get<T>(path: string, parse: (value: unknown) => T | null): Promise<T> {
    if (!SAFE_PATH.test(path) || path.includes("..")) {
      throw new Error("path must be a same-origin absolute path");
    }
    const headers = new Headers({ Accept: "application/json" });
    const token = this.#tokens.get();
    if (token !== null) headers.set("Authorization", `Bearer ${token}`);

    let response: Response;
    try {
      response = await this.#fetch(`${this.#basePath}${path}`, {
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
      if (error.status === 401) this.#tokens.clear();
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
}
