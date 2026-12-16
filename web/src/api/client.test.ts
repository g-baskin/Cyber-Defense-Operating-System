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
