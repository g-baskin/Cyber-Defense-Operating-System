import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { TokenStore } from "./api/client";
import { App } from "./App";
import * as fx from "./test/fixtures";

afterEach(() => {
  cleanup();
  window.location.hash = "";
});

const WHOAMI = {
  actor_id: "actor-a", tenant_id: "tenant-a", roles: ["analyst"], purpose: "synthetic telemetry assessment",
  request_id: "r", expires_at: "2026-12-16T13:00:00Z",
};

describe("App flow", () => {
  it("signs in, opens a screen and returns to sign-in when the session expires", async () => {
    let expired = false;
    const fetch = fx.fakeFetch({
      "/api/v1/whoami": [200, WHOAMI],
      "/api/v1/agents": () => (expired ? [401, fx.error("identity_expired")] : [200, fx.page([fx.definition])]),
      "/api/v1/sources": [200, fx.page([fx.source()])],
    });
    const tokens = new TokenStore();
    window.location.hash = "#/agents";
    const view = render(<App tokens={tokens} fetchImpl={fetch.impl} />);
    fireEvent.change(screen.getByLabelText("Development token"), { target: { value: "synthetic-dev-token-0000000000000000" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Disabled")).toBeTruthy();
    expect(screen.getByTestId("principal").textContent).toContain("tenant-a");

    expired = true;
    window.location.hash = "#/sources";
    fireEvent(window, new HashChangeEvent("hashchange"));
    await screen.findByText("Synthetic perimeter firewall");
    window.location.hash = "#/agents";
    fireEvent(window, new HashChangeEvent("hashchange"));
    expect((await screen.findByRole("alert")).textContent).toContain("identity_expired");
    expect(screen.getByLabelText("Development token")).toBeTruthy();
    expect(tokens.get()).toBeNull();
    view.unmount();
  });
});
