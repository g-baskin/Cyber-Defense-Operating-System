import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ApiClient, TokenStore } from "../api/client";
import { ClientContext } from "../components/common";
import { Layout } from "../components/Layout";
import { parseRoute, SECTIONS } from "../routes";
import * as fx from "../test/fixtures";
import { Screen } from "./index";

const SYNTHETIC_PRINCIPAL = { actorId: "synthetic actor", tenantId: "synthetic tenant", roles: ["analyst"] };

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
      <Layout current={route.section} principal={SYNTHETIC_PRINCIPAL} onSignOut={() => undefined}>
        <Screen route={route} />
      </Layout>
    </ClientContext.Provider>,
  );
  return { ...view, calls: fetch.calls };
}

const FORBIDDEN_CLAIMS = /\b(secure|compliant|certified)\b/i;

function expectInert(container: HTMLElement) {
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("script")).toBeNull();
}

describe("Sources", () => {
  it("lists sources with unknown and unassigned states distinct", async () => {
    const { calls } = renderAt("#/sources", {
      "/api/v1/sources": [200, fx.page([
        fx.source(),
        fx.source({ source_id: fx.SOURCE_B.replace("b", "c"), display_name: "Synthetic IdP", resolution: "unknown", owner_status: "unassigned", owner_id: null }),
      ])],
    });
    const table = await screen.findByRole("table");
    expect(within(table).getByRole("link", { name: "Synthetic perimeter firewall" }).getAttribute("href")).toBe(`#/sources/${fx.SOURCE_A}`);
    expect(within(table).getByText("Unknown (not determined)")).toBeTruthy();
    expect(within(table).getByText("Unassigned")).toBeTruthy();
    expect(calls).toEqual(["/api/v1/sources"]);
  });

  it("sends labelled filter values and pages with the opaque cursor", async () => {
    const { calls } = renderAt("#/sources", {
      "/api/v1/sources": (url) => (url.searchParams.get("cursor") === "c2" ? [200, fx.page([fx.source({ display_name: "Page two" })])] : [200, fx.page([fx.source()], "c2")]),
    });
    await screen.findByText("Synthetic perimeter firewall");
    fireEvent.change(screen.getByLabelText("Eligibility"), { target: { value: "unknown" } });
    await waitFor(() => expect(calls).toContain("/api/v1/sources?eligibility=unknown"));
    fireEvent.click(await screen.findByRole("button", { name: "Next page" }));
    await screen.findByText("Page two");
    expect(calls).toContain("/api/v1/sources?eligibility=unknown&cursor=c2");
    fireEvent.click(screen.getByRole("button", { name: "Previous page" }));
    await screen.findByText("Synthetic perimeter firewall");
  });

  it("resets to page 1 when a filter changes and is then restored", async () => {
    const { calls } = renderAt("#/sources", {
      "/api/v1/sources": (url) => (url.searchParams.get("cursor") === "c2" ? [200, fx.page([fx.source({ display_name: "Page two" })])] : [200, fx.page([fx.source()], "c2")]),
    });
    await screen.findByText("Synthetic perimeter firewall");
    fireEvent.click(await screen.findByRole("button", { name: "Next page" }));
    await screen.findByText("Page two");
    fireEvent.change(screen.getByLabelText("Eligibility"), { target: { value: "unknown" } });
    await screen.findByText("Synthetic perimeter firewall");
    fireEvent.change(screen.getByLabelText("Eligibility"), { target: { value: "" } });
    await screen.findByText("Synthetic perimeter firewall");
    expect(screen.queryByText("Page two")).toBeNull();
    expect(screen.getByRole("table").querySelector("caption")?.textContent).toBe("sources, page 1");
    expect(screen.getByRole("button", { name: "Previous page" })).toHaveProperty("disabled", true);
    expect(calls).toEqual(["/api/v1/sources", "/api/v1/sources?cursor=c2", "/api/v1/sources?eligibility=unknown", "/api/v1/sources"]);
  });

  it("shows an empty list as empty, not as withheld or unknown", async () => {
    renderAt("#/sources", { "/api/v1/sources": [200, fx.page([])] });
    const status = await screen.findByText(/No sources returned/);
    expect(status.textContent).toContain("not proof that none exist");
    expect(screen.queryByText(/Withheld/)).toBeNull();
    expect(screen.queryByText(/Unknown/)).toBeNull();
  });

  it("shows owner history to an admin", async () => {
    renderAt(`#/sources/${fx.SOURCE_A}`, {
      [`/api/v1/sources/${fx.SOURCE_A}`]: [200, fx.source()],
      [`/api/v1/sources/${fx.SOURCE_A}/owner-history`]: [200, fx.page([{ sequence: 1, action: "assigned", owner_id: "o-1", actor_id: "a-1", recorded_at: "2026-12-16T10:00:00Z" }])],
    });
    expect(await screen.findByRole("table", { name: /owner history entries/ })).toBeTruthy();
  });

  it("shows owner history as withheld for a non-admin while the source stays visible", async () => {
    renderAt(`#/sources/${fx.SOURCE_A}`, {
      [`/api/v1/sources/${fx.SOURCE_A}`]: [200, fx.source()],
      [`/api/v1/sources/${fx.SOURCE_A}/owner-history`]: [403, fx.error("authorization_denied")],
    });
    const section = (await screen.findByRole("heading", { name: "Owner history" })).closest("section") as HTMLElement;
    expect((await within(section).findByRole("alert")).textContent).toMatch(/^Withheld\./);
    expect(within(section).queryByText(/No owner history/)).toBeNull();
    expect(screen.getByRole("heading", { name: "Synthetic perimeter firewall" })).toBeTruthy();
  });

  it("shows another tenant's source ID as not found", async () => {
    const { calls } = renderAt(`#/sources/${fx.SOURCE_B}`, { [`/api/v1/sources/${fx.SOURCE_B}`]: [404, fx.error("not_found")] });
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/^Not found\./);
    expect(alert.textContent).toContain("not_found");
    expect(calls).toEqual([`/api/v1/sources/${fx.SOURCE_B}`]);
  });

  it("refuses a path-like identifier without calling the API", async () => {
    const { calls } = renderAt("#/sources/..%2Fevidence", {});
    expect((await screen.findByRole("alert")).textContent).toContain("invalid_request");
    expect(calls).toEqual([]);
  });
});

describe("Catalog", () => {
  it("lists profile and mapping revisions with status", async () => {
    renderAt("#/catalog", {
      "/api/v1/catalog/profiles": [200, fx.page([fx.profile, fx.candidateProfile])],
      "/api/v1/catalog/mappings": [200, fx.page([fx.mapping])],
    });
    const profiles = await screen.findByRole("table", { name: /profiles/ });
    expect(within(profiles).getByText("approved")).toBeTruthy();
    expect(within(profiles).getByText("candidate")).toBeTruthy();
    const mappings = await screen.findByRole("table", { name: /mappings/ });
    expect(within(mappings).getByText("ocsf 1.10.0 / network_activity")).toBeTruthy();
  });
});

describe("Evidence", () => {
  it("shows classification, redactions as withheld and content as inert text", async () => {
    const { container } = renderAt(`#/evidence/${fx.EVIDENCE_A}`, { [`/api/v1/evidence/${fx.EVIDENCE_A}`]: [200, fx.evidence] });
    expect(await screen.findByText("confidential", { selector: "strong" })).toBeTruthy();
    const redactions = screen.getByRole("table", { name: "Withheld content" });
    expect(within(redactions).getByText("Withheld (masked)")).toBeTruthy();
    expect(within(redactions).getByText("Withheld (removed)")).toBeTruthy();
    const content = screen.getByLabelText("Evidence content");
    expect(content.textContent).toContain("[masked]");
    expect(content.textContent).toContain(fx.HOSTILE.replaceAll('"', '\\"'));
    expectInert(container);
  });

  it.each([
    [403, "authorization_denied", /^Withheld\./],
    [404, "not_found", /^Not found\./],
  ])("shows HTTP %i as its own state", async (status, code, text) => {
    renderAt(`#/evidence/${fx.EVIDENCE_A}`, { [`/api/v1/evidence/${fx.EVIDENCE_A}`]: [status, fx.error(code)] });
    expect((await screen.findByRole("alert")).textContent).toMatch(text);
  });

  it("asks for an ID instead of showing empty data", () => {
    const { calls } = renderAt("#/evidence", {});
    expect(screen.getByLabelText("Evidence ID")).toBeTruthy();
    expect(calls).toEqual([]);
  });
});

describe("Jobs", () => {
  it("shows the summary and warns that zero is not verified absence", async () => {
    renderAt(`#/jobs/${fx.JOB_A}`, { [`/api/v1/jobs/${fx.JOB_A}`]: [200, fx.job] });
    expect(await screen.findByText("fixture_query")).toBeTruthy();
    expect(screen.getByText(/not verified absence/)).toBeTruthy();
    expect(screen.getByText("source_partial")).toBeTruthy();
  });
});

describe("Lookup reload", () => {
  it("re-submitting the current job ID retries after an error and refetches after success", async () => {
    let failing = true;
    const { calls } = renderAt(`#/jobs/${fx.JOB_A}`, {
      [`/api/v1/jobs/${fx.JOB_A}`]: () => (failing ? [503, fx.error("operation_failed")] : [200, fx.job]),
    });
    expect((await screen.findByRole("alert")).textContent).toContain("operation_failed");
    failing = false;
    expect((screen.getByLabelText("Job ID") as HTMLInputElement).value).toBe(fx.JOB_A);
    fireEvent.click(screen.getByRole("button", { name: "Look up" }));
    expect(await screen.findByText("fixture_query")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Look up" }));
    await waitFor(() => expect(calls).toHaveLength(3));
    expect(new Set(calls)).toEqual(new Set([`/api/v1/jobs/${fx.JOB_A}`]));
    expect(window.location.hash).toBe("");
  });

  it("submitting a different job ID navigates to it", () => {
    renderAt(`#/jobs/${fx.JOB_A}`, { [`/api/v1/jobs/${fx.JOB_A}`]: [200, fx.job] });
    fireEvent.change(screen.getByLabelText("Job ID"), { target: { value: "other-job" } });
    fireEvent.click(screen.getByRole("button", { name: "Look up" }));
    expect(window.location.hash).toBe("#/jobs/other-job");
  });
});

describe("ATT&CK", () => {
  it("lists tactics and shows a looked-up technique", async () => {
    renderAt("#/attack/T1059", {
      "/api/v1/attack/tactics": [200, fx.page([fx.tactic])],
      "/api/v1/attack/techniques/T1059": [200, fx.technique],
    });
    expect(await screen.findByText("Command and Scripting Interpreter")).toBeTruthy();
    expect(await screen.findByText("TA0002")).toBeTruthy();
  });
});

describe("Detection", () => {
  it("lists use cases as requirements, not validated detections", async () => {
    renderAt("#/detection", { "/api/v1/detection/usecases": [200, fx.page([fx.useCase])] });
    expect(await screen.findByText("Synthetic authentication burst")).toBeTruthy();
    expect(screen.getByText(/not a deployed or validated detection/)).toBeTruthy();
  });
});

describe("Compliance", () => {
  it("shows catalogs and controls with a visible not-a-certification note", async () => {
    const { calls } = renderAt("#/compliance", {
      "/api/v1/compliance/frameworks": [200, fx.page([fx.framework])],
      "/api/v1/compliance/controls": [200, fx.page([fx.control])],
    });
    expect(screen.getByRole("note").textContent).toContain("Not a certification.");
    expect(await screen.findByText("GV.OC-01")).toBeTruthy();
    expect(await screen.findByText("None")).toBeTruthy();
    expect(calls).toContain("/api/v1/compliance/controls?framework=nist-csf-2.0");
  });
});

describe("Agents", () => {
  it("shows execution as disabled and descriptions as inert text", async () => {
    const { container } = renderAt("#/agents", { "/api/v1/agents": [200, fx.page([fx.definition])] });
    const table = await screen.findByRole("table");
    expect(within(table).getByText("Disabled")).toBeTruthy();
    expect(within(table).getByText(fx.HOSTILE)).toBeTruthy();
    expectInert(container);
  });
});

describe("Reserved views", () => {
  it.each(["#/source-health", "#/coverage", "#/findings"])("%s says not yet available and calls nothing", (hash) => {
    const { calls } = renderAt(hash, {});
    expect(screen.getByRole("status").textContent).toContain("Not yet available.");
    expect(screen.queryByRole("table")).toBeNull();
    expect(calls).toEqual([]);
  });
});

describe("Claims and keyboard access", () => {
  it.each(SECTIONS.map((section) => [section.id]))("%s makes no secure or compliant claim", async (id) => {
    const { container } = renderAt(`#/${id}`, {
      "/api/v1/sources": [200, fx.page([fx.source()])],
      "/api/v1/catalog/profiles": [200, fx.page([fx.profile])],
      "/api/v1/catalog/mappings": [200, fx.page([fx.mapping])],
      "/api/v1/attack/tactics": [200, fx.page([fx.tactic])],
      "/api/v1/detection/usecases": [200, fx.page([fx.useCase])],
      "/api/v1/compliance/frameworks": [200, fx.page([fx.framework])],
      "/api/v1/compliance/controls": [200, fx.page([fx.control])],
      "/api/v1/agents": [200, fx.page([fx.definition])],
    });
    await waitFor(() => expect(screen.queryByText(/^Loading/)).toBeNull());
    expect(container.textContent).not.toMatch(FORBIDDEN_CLAIMS);
  });

  it("reaches navigation, filters, row links and paging by keyboard focus", async () => {
    renderAt("#/sources", { "/api/v1/sources": [200, fx.page([fx.source()], "next")] });
    await screen.findByRole("table");
    const focusables = [
      ...within(screen.getByRole("navigation", { name: "Workspace" })).getAllByRole("link"),
      ...within(screen.getByRole("group", { name: "Source filters" })).getAllByRole("combobox"),
      screen.getByRole("link", { name: "Synthetic perimeter firewall" }),
      screen.getByRole("button", { name: "Next page" }),
    ];
    expect(focusables).toHaveLength(SECTIONS.length + 4 + 2);
    for (const element of focusables) {
      expect(element.tabIndex).toBe(0);
      element.focus();
      expect(document.activeElement).toBe(element);
    }
    expect(screen.getByRole("button", { name: "Previous page" })).toHaveProperty("disabled", true);
  });
});
