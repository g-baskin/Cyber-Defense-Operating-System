import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClient, TokenStore } from "../api/client";
import { ClientContext } from "../components/common";
import { Layout } from "../components/Layout";
import { parseRoute, SECTIONS } from "../routes";
import * as fx from "../test/fixtures";
import { Screen } from "./index";

const PRINCIPAL = { actorId: "synthetic actor", tenantId: "synthetic tenant", roles: ["analyst"] };

afterEach(() => {
  cleanup();
  window.location.hash = "";
});

function renderAt(hash: string, routes: Parameters<typeof fx.fakeFetch>[0]) {
  const fetch = fx.fakeFetch(routes);
  const tokens = new TokenStore();
  tokens.set("synthetic-dev-token-0000000000000000");
  const client = new ApiClient({ tokens, fetchImpl: fetch.impl });
  const route = parseRoute(hash);
  const view = render(
    <ClientContext.Provider value={client}>
      <Layout current={route.section} principal={PRINCIPAL} onSignOut={() => undefined}>
        <Screen route={route} />
      </Layout>
    </ClientContext.Provider>,
  );
  return { ...view, calls: fetch.calls };
}

describe("Source health (ENG-023g)", () => {
  it("is enabled and lists complete and partial assessments without calling partial adequate", async () => {
    expect(SECTIONS.find((section) => section.id === "source-health")?.available).toBe(true);
    const { calls } = renderAt("#/source-health", {
      "/api/v1/health/sources": [200, fx.healthPage([fx.health(), fx.partialHealth()])],
    });
    const table = await screen.findByRole("table");
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);
    const [complete, partial] = [rows[1] as HTMLElement, rows[2] as HTMLElement];
    expect(within(complete).getByRole("link").getAttribute("href")).toBe(`#/source-health/${fx.SOURCE_A}`);
    expect(complete.textContent).toContain("Complete");
    expect(partial.textContent).toContain("Partial (row_limit)");
    // Adequacy of a partial query is unknown, never "Yes"; tested stays unknown without evidence.
    expect(within(partial).getAllByText("Unknown (not determined)")).toHaveLength(2);
    expect(within(partial).queryByText("Yes", { selector: "td" })).not.toBeNull(); // observed only
    expect(screen.getByText(/Observed is not detection/)).toBeTruthy();
    expect(calls).toEqual(["/api/v1/health/sources"]);
  });

  it("sends the closed filter values and resets paging", async () => {
    const { calls } = renderAt("#/source-health", {
      "/api/v1/health/sources": (url) =>
        url.searchParams.get("cursor") === "c2" ? [200, fx.healthPage([fx.partialHealth()])] : [200, fx.healthPage([fx.health()], 0, "c2")],
    });
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByText("Partial (row_limit)");
    fireEvent.change(screen.getByLabelText("Result"), { target: { value: "partial" } });
    fireEvent.change(screen.getByLabelText("Owner status"), { target: { value: "unassigned" } });
    await waitFor(() => expect(calls.at(-1)).toBe("/api/v1/health/sources?result_state=partial&owner_status=unassigned"));
    expect(calls).toContain("/api/v1/health/sources?cursor=c2");
    expect([...(screen.getByLabelText("Result") as HTMLSelectElement).options].map((o) => o.value)).toEqual(["", "complete", "partial", "unobserved"]);
  });

  it("states withheld assessments and an empty list without implying none exist", async () => {
    renderAt("#/source-health", { "/api/v1/health/sources": [200, fx.healthPage([], 2)] });
    expect(await screen.findByText("2 assessments are above your evidence clearance and withheld.")).toBeTruthy();
    expect(screen.getByText(/not proof that none exist/)).toBeTruthy();
  });

  it("shows axes, field quality, time quality, limitations and links as inert text", async () => {
    const hostile = fx.health({ limitations: [fx.HOSTILE], partial_reasons: [fx.HOSTILE], result_state: "partial" });
    const { container } = renderAt(`#/source-health/${fx.SOURCE_A}`, {
      [`/api/v1/health/sources/${fx.SOURCE_A}`]: [200, hostile],
    });
    await screen.findByRole("heading", { name: /Assessment axes/ });
    const axes = screen.getAllByRole("table")[0] as HTMLElement;
    expect(within(axes).getAllByRole("row").map((r) => r.firstChild?.textContent)).toEqual(["Axis", "documented", "applicable", "configured", "accessible", "observed", "adequate", "tested"]);
    expect(within(axes).getByText("no test evidence")).toBeTruthy();
    expect(screen.getByText("present valid 5, invalid value 2")).toBeTruthy();
    expect(screen.getByText("valid 5, invalid 1, ambiguous tz 1")).toBeTruthy();
    expect(screen.getByText("47 of 49 (95.92%)")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Open source" }).getAttribute("href")).toBe(`#/sources/${fx.SOURCE_A}`);
    expect(screen.getByRole("link", { name: fx.EVIDENCE_A }).getAttribute("href")).toBe(`#/evidence/${fx.EVIDENCE_A}`);
    expect(screen.getAllByText(fx.HOSTILE, { exact: false }).length).toBeGreaterThan(0);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
  });

  it("shows another tenant's source as not found and a denied role as withheld", async () => {
    renderAt(`#/source-health/${fx.SOURCE_B}`, { [`/api/v1/health/sources/${fx.SOURCE_B}`]: [404, fx.error("not_found")] });
    expect((await screen.findByRole("alert")).textContent).toContain("Not found.");
    cleanup();
    renderAt("#/source-health", { "/api/v1/health/sources": [403, fx.error("authorization_denied")] });
    expect((await screen.findByRole("alert")).textContent).toContain("Withheld.");
  });

  it("rejects malformed responses and identifiers instead of showing them", async () => {
    const broken = fx.health({ axes: [{ name: "observed", state: "yes" }] });
    renderAt("#/source-health", { "/api/v1/health/sources": [200, fx.healthPage([broken])] });
    expect((await screen.findByRole("alert")).textContent).toContain("invalid_response");
    cleanup();
    renderAt("#/source-health", { "/api/v1/health/sources": [200, { ...fx.page([fx.health()]) }] });
    expect((await screen.findByRole("alert")).textContent).toContain("invalid_response");
    cleanup();
    const { calls } = renderAt("#/source-health/..%2Fsources", {});
    expect((await screen.findByRole("alert")).textContent).toContain("invalid_request");
    expect(calls).toEqual([]);
  });
});
