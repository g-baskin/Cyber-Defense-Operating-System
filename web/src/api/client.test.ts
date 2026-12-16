import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError, KNOWN_ERROR_CODES, TokenStore, toApiError } from "./client";

const TOKEN = "synthetic-dev-token-0000000000000000";

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorBody(code: string, message = "Synthetic message.", requestId = "req-1") {
  return { error: { code, message, request_id: requestId } };
}

async function caught(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof ApiError) return error;
    throw error;
  }
  throw new Error("expected ApiError");
}

afterEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
});

describe("error code mapping", () => {
  it.each(KNOWN_ERROR_CODES.map((code) => [code]))("keeps stable server code %s", (code) => {
    const error = toApiError(403, errorBody(code));
    expect(error.code).toBe(code);
    expect(error.status).toBe(403);
    expect(error.requestId).toBe("req-1");
    expect(error.serverMessage).toBe("Synthetic message.");
  });

  it("maps an unrecognised server code to unknown_error", () => {
    expect(toApiError(500, errorBody("something_new")).code).toBe("unknown_error");
  });

  it("maps a missing or malformed error body to invalid_response", () => {
    expect(toApiError(502, undefined).code).toBe("invalid_response");
    expect(toApiError(502, { detail: "x" }).code).toBe("invalid_response");
    expect(toApiError(502, "<html>").code).toBe("invalid_response");
  });

  it("bounds server text length", () => {
    const error = toApiError(400, errorBody("invalid_request", "x".repeat(5000)));
    expect(error.serverMessage).toHaveLength(500);
  });

  it("surfaces network failure as network_error", async () => {
    const tokens = new TokenStore();
    const client = new ApiClient({ tokens, fetchImpl: vi.fn().mockRejectedValue(new TypeError()) });
    expect((await caught(client.capabilities())).code).toBe("network_error");
  });

  it("rejects a success body with the wrong shape", async () => {
    const client = new ApiClient({
      tokens: new TokenStore(),
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(200, { version: 1 })),
    });
    expect((await caught(client.capabilities())).code).toBe("invalid_response");
  });

  it("clears the in-memory token on 401", async () => {
    const tokens = new TokenStore();
    tokens.set(TOKEN);
    const client = new ApiClient({
      tokens,
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(401, errorBody("identity_expired"))),
    });
    expect((await caught(client.whoami())).code).toBe("identity_expired");
    expect(tokens.get()).toBeNull();
  });

  it("keeps the token on 403", async () => {
    const tokens = new TokenStore();
    tokens.set(TOKEN);
    const client = new ApiClient({
      tokens,
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(403, errorBody("authorization_denied"))),
    });
    expect((await caught(client.whoami())).code).toBe("authorization_denied");
    expect(tokens.get()).toBe(TOKEN);
  });
});

describe("token handling", () => {
  it("sends the token only as a bearer header, same-origin, without credentials", async () => {
    const tokens = new TokenStore();
    tokens.set(TOKEN);
    const fetchImpl = vi.fn().mockResolvedValue(
      jsonResponse(200, {
        actor_id: "a",
        tenant_id: "t",
        roles: ["viewer"],
        purpose: "p",
        request_id: "r",
        expires_at: "2026-12-15T20:00:00Z",
      }),
    );
    const client = new ApiClient({ tokens, fetchImpl });
    await client.whoami();
    const [url, init] = fetchImpl.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/v1/whoami");
    expect(url).not.toContain(TOKEN);
    expect(new Headers(init.headers).get("Authorization")).toBe(`Bearer ${TOKEN}`);
    expect(init.credentials).toBe("omit");
    expect(init.redirect).toBe("error");
  });

  it("never persists the token to web storage or cookies", async () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    const tokens = new TokenStore();
    tokens.set(TOKEN);
    const client = new ApiClient({
      tokens,
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(401, errorBody("identity_invalid"))),
    });
    await caught(client.whoami());
    expect(setItem).not.toHaveBeenCalled();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(document.cookie).not.toContain(TOKEN);
  });

  it("rejects blank or whitespace tokens", () => {
    const tokens = new TokenStore();
    expect(() => tokens.set("   ")).toThrow(ApiError);
    expect(() => tokens.set("a b")).toThrow(ApiError);
    expect(tokens.get()).toBeNull();
  });

  it("refuses cross-origin base paths so the token cannot leave the origin", () => {
    const tokens = new TokenStore();
    for (const basePath of ["https://example.invalid/api", "//example.invalid/api", "/api/../x"]) {
      expect(() => new ApiClient({ tokens, basePath })).toThrow();
    }
  });
});

describe("workspace endpoints", () => {
  it("builds paths and drops empty filters", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse(200, { items: [], limit: 50 }));
    const client = new ApiClient({ tokens: new TokenStore(), fetchImpl });
    const page = await client.sources({ eligibility: "unknown", owner_status: "", cursor: undefined });
    expect(page).toEqual({ items: [], limit: 50, next_cursor: null });
    expect(fetchImpl.mock.calls[0]?.[0]).toBe("/api/v1/sources?eligibility=unknown");
  });

  it.each(["../evidence", "a/b", "..", "", "x".repeat(129), "id?x=1"])(
    "rejects identifier %j before any request",
    async (id) => {
      const fetchImpl = vi.fn();
      const client = new ApiClient({ tokens: new TokenStore(), fetchImpl });
      await expect(client.source(id)).rejects.toMatchObject({ code: "invalid_request" });
      expect(fetchImpl).not.toHaveBeenCalled();
    },
  );

  it("rejects a page whose item has the wrong shape", async () => {
    const client = new ApiClient({
      tokens: new TokenStore(),
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(200, { items: [{ source_id: 1 }], limit: 50 })),
    });
    expect((await caught(client.sources())).code).toBe("invalid_response");
  });

  it("defaults execution and certification flags to false when omitted", async () => {
    const definition = {
      definition_id: "d", kind: "agent", version: "1", revision: 1, review_status: "draft",
      owner_id: "o", description: "x", content_digest: "0", risk_tier: null, role: null,
    };
    const client = new ApiClient({
      tokens: new TokenStore(),
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(200, { items: [definition], limit: 50 })),
    });
    expect((await client.agents()).items[0]?.execution_enabled).toBe(false);
  });

  it("notifies the app after a 401 so it can return to sign-in", async () => {
    const tokens = new TokenStore();
    tokens.set(TOKEN);
    const onUnauthenticated = vi.fn();
    const client = new ApiClient({
      tokens,
      onUnauthenticated,
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(401, errorBody("identity_expired"))),
    });
    await caught(client.agents());
    expect(onUnauthenticated).toHaveBeenCalledWith(expect.objectContaining({ code: "identity_expired" }));
  });

  it("maps every ENG-023a workspace error code", () => {
    for (const code of ["not_found", "invalid_filter", "invalid_cursor", "invalid_page_size", "service_unavailable"]) {
      expect(toApiError(400, errorBody(code)).code).toBe(code);
    }
  });
});


describe("AI assurance and cases endpoints", () => {
  it("maps the cases write-path error codes", () => {
    for (const code of ["request_too_large", "unsupported_media_type"]) {
      expect(toApiError(413, errorBody(code)).code).toBe(code);
    }
  });

  it("refuses path-like asset and case IDs before any request", async () => {
    const fetchImpl = vi.fn();
    const client = new ApiClient({ tokens: new TokenStore(), fetchImpl });
    await expect(client.aiAsset("../ai/coverage")).rejects.toMatchObject({ code: "invalid_request" });
    await expect(client.caseTimeline("a/b")).rejects.toMatchObject({ code: "invalid_request" });
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("treats a missing conformance field as not assessed and any other value as invalid", async () => {
    const register = { register_version: "1", retrieved_on: "2026-12-15", items: [] };
    const ok = new ApiClient({ tokens: new TokenStore(), fetchImpl: vi.fn().mockResolvedValue(jsonResponse(200, register)) });
    expect((await ok.aiFrameworks()).conformance).toBe("not_assessed");
    const bad = new ApiClient({
      tokens: new TokenStore(),
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(200, { ...register, conformance: "pass" })),
    });
    expect((await caught(bad.aiFrameworks())).code).toBe("invalid_response");
  });
});
