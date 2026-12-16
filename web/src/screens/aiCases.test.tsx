import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClient, TokenStore } from "../api/client";
import { ClientContext } from "../components/common";
import { Layout } from "../components/Layout";
import { CASES_API_ENABLED, parseRoute, SECTIONS } from "../routes";
import * as fx from "../test/fixtures";
import { Screen } from "./index";

const SYNTHETIC_PRINCIPAL = { actorId: "synthetic actor", tenantId: "synthetic tenant", roles: ["analyst"] };

afterEach(() => {
  cleanup();
  window.location.hash = "";
});

/** Renders the routed screen through the app router (the cases API is served, so Cases is enabled). */
function renderAt(hash: string, routes: Parameters<typeof fx.fakeFetch>[0]) {
  const fetch = fx.fakeFetch(routes);
  const tokens = new TokenStore();
  tokens.set("synthetic-dev-token-0000000000000000");
  const client = new ApiClient({ tokens, fetchImpl: fetch.impl });
  const route = parseRoute(hash);
  const view = render(
    <ClientContext.Provider value={client}>
      <Layout current={route.section} principal={SYNTHETIC_PRINCIPAL} onSignOut={() => undefined}>
        <Screen route={route} />
      </Layout>
    </ClientContext.Provider>,
  );
  return { ...view, calls: fetch.calls };
}

const AI_ROUTES = {
  "/api/v1/ai/inventory": [200, fx.inventory],
  "/api/v1/ai/coverage": [200, fx.coverage],
  "/api/v1/ai/framework-evidence": [200, fx.frameworkEvidence],
  "/api/v1/ai/frameworks": [200, fx.frameworks],
} satisfies Parameters<typeof fx.fakeFetch>[0];

const CLAIMS = /\b(secure|compliant|conformant|certified|passes|meets)\b/i;

function inert(container: HTMLElement) {
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("script")).toBeNull();
}

describe("AI assurance", () => {
  it("shows the no-conformance and execution-disabled notes and every section", async () => {
    const { container } = renderAt("#/ai-assurance", AI_ROUTES);
    expect(screen.getByRole("note").textContent).toContain("No conformance assessment.");
    expect(screen.getByText(/execution is disabled/)).toBeTruthy();
    const register = await screen.findByRole("table", { name: "Registered frameworks" });
    expect(within(register).getAllByText("Not assessed")).toHaveLength(2);
    expect(within(register).getByText("draft")).toBeTruthy();
    const requirements = await screen.findByRole("table", { name: "Requirements and linked evidence" });
    expect(within(requirements).getByText("Not assessed: mapping is a candidate")).toBeTruthy();
    await waitFor(() => expect(screen.queryByText(/^Loading/)).toBeNull());
    expect(container.textContent).not.toMatch(CLAIMS);
    inert(container);
  });

  it("shows unknown population and unknown denominators as unknown, not as zero or complete", async () => {
    renderAt("#/ai-assurance", AI_ROUTES);
    const table = await screen.findByRole("table", { name: "Coverage by dimension" });
    const model = within(table).getByText("model").closest("tr") as HTMLElement;
    expect(model.textContent).toContain("1 of unknown total");
    expect(model.textContent).toContain("Unknown (inventory_has_unknowns)");
    expect(model.textContent).toContain("Cannot tell");
    const identity = within(table).getByText("identity").closest("tr") as HTMLElement;
    expect(identity.textContent).toContain("4 of 4 (100%)");
    expect(screen.getByText(/inventory is incomplete/)).toBeTruthy();
  });

  it("lists unknown inventory items explicitly and renders hostile names as text", async () => {
    const { container } = renderAt("#/ai-assurance", AI_ROUTES);
    const assets = await screen.findByRole("table", { name: "AI assets" });
    expect(within(assets).getByText(fx.HOSTILE)).toBeTruthy();
    expect(within(assets).getAllByText("Unknown (not determined)").length).toBeGreaterThan(0);
    expect(within(assets).getAllByText("No owner recorded").length).toBe(2);
    expect(screen.getByText("model-y")).toBeTruthy();
    expect(screen.getByText("tool-z")).toBeTruthy();
    inert(container);
  });

  it("an empty inventory is empty, not proof of no AI use", async () => {
    renderAt("#/ai-assurance", { ...AI_ROUTES, "/api/v1/ai/inventory": [200, { ...fx.inventory, assets: [] }] });
    expect((await screen.findByText(/No AI assets are registered/)).textContent).toContain("not proof");
  });

  it("a withheld section stays withheld while other sections render", async () => {
    renderAt("#/ai-assurance", { ...AI_ROUTES, "/api/v1/ai/framework-evidence": [403, fx.error("authorization_denied")] });
    const section = screen.getByRole("heading", { name: "Framework evidence" }).closest("section") as HTMLElement;
    expect((await within(section).findByRole("alert")).textContent).toMatch(/^Withheld\./);
    expect(await screen.findByRole("table", { name: "Registered frameworks" })).toBeTruthy();
  });

  it("rejects a framework response that claims a conformance result", async () => {
    renderAt("#/ai-assurance", {
      ...AI_ROUTES,
      "/api/v1/ai/frameworks": [200, { ...fx.frameworks, conformance: "conformant" }],
    });
    const section = screen.getByRole("heading", { name: "Framework register" }).closest("section") as HTMLElement;
    expect((await within(section).findByRole("alert")).textContent).toContain("invalid_response");
  });

  it("opens an asset and shows another tenant's asset as not found", async () => {
    renderAt(`#/ai-assurance/${fx.ASSET_A}`, { [`/api/v1/ai/inventory/assets/${fx.ASSET_A}`]: [200, fx.asset()] });
    expect(await screen.findByRole("heading", { name: "Synthetic triage assistant" })).toBeTruthy();
    expect(screen.getByText("kind: uses_model, target: model-x")).toBeTruthy();
    cleanup();
    const { calls } = renderAt(`#/ai-assurance/${fx.ASSET_B}`, { [`/api/v1/ai/inventory/assets/${fx.ASSET_B}`]: [404, fx.error("not_found")] });
    expect((await screen.findByRole("alert")).textContent).toMatch(/^Not found\./);
    expect(calls).toEqual([`/api/v1/ai/inventory/assets/${fx.ASSET_B}`]);
  });
});

describe("Cases", () => {
  it("is enabled now that the cases API is served, and routes through the app", async () => {
    expect(CASES_API_ENABLED).toBe(true);
    expect(SECTIONS.find((section) => section.id === "cases")?.available).toBe(true);
    const { calls } = renderAt("#/cases", { "/api/v1/cases": [200, fx.page([fx.caseSummary()])] });
    expect(await screen.findByRole("link", { name: "Synthetic authentication burst" })).toBeTruthy();
    expect(screen.queryByText(/Not yet available/)).toBeNull();
    expect(calls).toEqual(["/api/v1/cases"]);
  });

  it("lists cases with links and narrows the loaded page with labelled filters", async () => {
    const { calls } = renderAt("#/cases", {
      "/api/v1/cases": [200, fx.page([fx.caseSummary(), fx.caseSummary({ case_id: fx.CASE_B, title: "Closed synthetic case", status: "closed", severity: "low" })])],
    });
    const table = await screen.findByRole("table");
    expect(within(table).getByRole("link", { name: "Synthetic authentication burst" }).getAttribute("href")).toBe(`#/cases/${fx.CASE_A}`);
    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "closed" } });
    expect(within(screen.getByRole("table")).queryByText("Synthetic authentication burst")).toBeNull();
    expect(within(screen.getByRole("table")).getByText("Closed synthetic case")).toBeTruthy();
    expect(calls).toEqual(["/api/v1/cases"]);
  });

  it("shows an empty case list as empty", async () => {
    renderAt("#/cases", { "/api/v1/cases": [200, fx.page([])] });
    expect((await screen.findByText(/No cases returned/)).textContent).toContain("not proof");
  });

  it("shows detail, agent verdicts as unreviewed proposals, and the timeline", async () => {
    const { container, calls } = renderAt(`#/cases/${fx.CASE_A}`, {
      [`/api/v1/cases/${fx.CASE_A}`]: [200, fx.caseDetail()],
      [`/api/v1/cases/${fx.CASE_A}/timeline`]: [200, fx.page(fx.timeline)],
    });
    expect(await screen.findByRole("heading", { name: "Synthetic authentication burst" })).toBeTruthy();
    expect(screen.getByText("SOC tier 2")).toBeTruthy();
    expect(within(screen.getByRole("table", { name: "Verdicts" })).getByText(/Agent proposal \(synthetic-triage-agent\), not reviewed by a person/)).toBeTruthy();
    expect(within(screen.getByRole("table", { name: "Alerts" })).getByText(fx.HOSTILE)).toBeTruthy();
    const timeline = await screen.findByRole("table", { name: /timeline entries/ });
    expect(within(timeline).getByText("case_opened")).toBeTruthy();
    expect(calls).toContain(`/api/v1/cases/${fx.CASE_A}/timeline`);
    inert(container);
  });

  it("shows redacted fields as withheld, not as empty", async () => {
    renderAt(`#/cases/${fx.CASE_A}`, {
      [`/api/v1/cases/${fx.CASE_A}`]: [200, fx.caseDetail(true)],
      [`/api/v1/cases/${fx.CASE_A}/timeline`]: [200, fx.page(fx.timeline)],
    });
    expect(await screen.findByText(/withheld at your clearance/)).toBeTruthy();
    const owner = screen.getByText("Owner").nextElementSibling as HTMLElement;
    expect(owner.textContent).toBe("Withheld (redacted)");
    const timeline = await screen.findByRole("table", { name: /timeline entries/ });
    expect(within(timeline).getByText("Withheld (redacted)")).toBeTruthy();
    expect(screen.queryByText("[masked]")).toBeNull();
  });

  it.each([
    [404, "not_found", /^Not found\./],
    [403, "authorization_denied", /^Withheld\./],
  ])("shows HTTP %i on a case as its own state", async (status, code, text) => {
    renderAt(`#/cases/${fx.CASE_B}`, { [`/api/v1/cases/${fx.CASE_B}`]: [status, fx.error(code)] });
    expect((await screen.findByRole("alert")).textContent).toMatch(text);
  });

  it("reaches case links, filters and paging by keyboard focus", async () => {
    renderAt("#/cases", { "/api/v1/cases": [200, fx.page([fx.caseSummary()], "next")] });
    await screen.findByRole("table");
    const focusables = [
      ...within(screen.getByRole("group", { name: /Case filters/ })).getAllByRole("combobox"),
      screen.getByRole("link", { name: "Synthetic authentication burst" }),
      screen.getByRole("button", { name: "Next page" }),
    ];
    for (const element of focusables) {
      expect(element.tabIndex).toBe(0);
      element.focus();
      expect(document.activeElement).toBe(element);
    }
  });
});
