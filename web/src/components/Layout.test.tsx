import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import { SECTIONS, sectionFromHash } from "../routes";
import { Layout } from "./Layout";
import { SignIn } from "./SignIn";

const HOSTILE = '<img src=x onerror="alert(1)"><script>alert(2)</script>';

const ACTOR = { actorId: "actor", tenantId: "tenant", roles: ["analyst"] };

afterEach(cleanup);

describe("Layout", () => {
  it("exposes every section as a keyboard-reachable link", () => {
    render(<Layout current={sectionFromHash("#/coverage")} principal={ACTOR} onSignOut={vi.fn()} />);
    const nav = screen.getByRole("navigation", { name: "Workspace" });
    const links = within(nav).getAllByRole("link");
    expect(links.map((link) => link.textContent)).toEqual(SECTIONS.map((s) => s.label));
    for (const link of links) {
      expect(link.getAttribute("href")).toMatch(/^#\//);
      expect(link.tabIndex).toBe(0);
      link.focus();
      expect(document.activeElement).toBe(link);
    }
    expect(within(nav).getByRole("link", { name: "Coverage" }).getAttribute("aria-current")).toBe(
      "page",
    );
  });

  it("provides a skip link and moves focus to the section heading", () => {
    render(<Layout current={sectionFromHash("#/agents")} principal={ACTOR} onSignOut={vi.fn()} />);
    expect(screen.getByRole("link", { name: "Skip to content" }).getAttribute("href")).toBe("#main");
    expect(document.activeElement).toBe(screen.getByRole("heading", { level: 1, name: "Agents" }));
  });

  it("skip link focuses main content without changing the routed section", () => {
    window.location.hash = "#/compliance";
    render(
      <Layout current={sectionFromHash(window.location.hash)} principal={ACTOR} onSignOut={vi.fn()} />,
    );
    const skip = screen.getByRole("link", { name: "Skip to content" });
    skip.focus();
    const notPrevented = fireEvent.click(skip);
    expect(notPrevented).toBe(false);
    expect(window.location.hash).toBe("#/compliance");
    expect(sectionFromHash(window.location.hash).id).toBe("compliance");
    expect(document.activeElement).toBe(screen.getByRole("main"));
    expect(screen.getByRole("main").tabIndex).toBe(-1);
    window.location.hash = "";
  });

  it("falls back to Sources for an unknown hash", () => {
    expect(sectionFromHash("#/<script>").id).toBe("sources");
  });

  it("shows the role first and shortened IDs with the full value on hover", () => {
    render(
      <Layout
        current={sectionFromHash("")}
        principal={{
          actorId: "442e1714-2861-5c1e-a4bf-3a79ea8cf400",
          tenantId: "00000000-0000-4000-8000-00000000000a",
          roles: ["analyst", "ai_reviewer"],
        }}
        onSignOut={vi.fn()}
      />,
    );
    const principal = screen.getByTestId("principal");
    expect(principal.querySelector(".principal-role")?.textContent).toBe("Analyst, Ai reviewer");
    const ids = [...principal.querySelectorAll<HTMLElement>(".principal-id")];
    expect(ids.map((el) => el.querySelector('[aria-hidden="true"]')?.textContent)).toEqual([
      "Tenant …00000a",
      "Actor …8cf400",
    ]);
    // Full IDs reach keyboard users (focusable, shown on focus) and screen readers (hidden text).
    expect(ids.map((el) => el.querySelector(".visually-hidden")?.textContent)).toEqual([
      "Tenant 00000000-0000-4000-8000-00000000000a",
      "Actor 442e1714-2861-5c1e-a4bf-3a79ea8cf400",
    ]);
    for (const el of ids) {
      expect(el.tabIndex).toBe(0);
      expect(el.dataset.full).toBe(el.querySelector(".visually-hidden")?.textContent);
    }
  });

  it("renders untrusted principal text as inert text", () => {
    const { container } = render(
      <Layout
        current={sectionFromHash("")}
        principal={{ actorId: HOSTILE, tenantId: HOSTILE, roles: [HOSTILE] }}
        onSignOut={vi.fn()}
      />,
    );
    expect(screen.getByTestId("principal").querySelector(".principal-role")?.textContent).toBe(HOSTILE);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
  });
});

describe("SignIn", () => {
  it("labels the token field and renders server error text as inert text", () => {
    const error = new ApiError("identity_invalid", 401, HOSTILE, HOSTILE);
    const { container } = render(<SignIn onSubmit={vi.fn()} busy={false} error={error} />);
    const input = screen.getByLabelText("Development token");
    expect(input.getAttribute("type")).toBe("password");
    expect(screen.getByRole("alert").textContent).toContain(HOSTILE);
    expect(screen.getByRole("alert").textContent).toContain("identity_invalid");
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
  });
});
