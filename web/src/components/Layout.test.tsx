import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import { SECTIONS, sectionFromHash } from "../routes";
import styles from "../styles.css?raw";
import { Layout } from "./Layout";
import { SignIn } from "./SignIn";

const HOSTILE = '<img src=x onerror="alert(1)"><script>alert(2)</script>';

function rule(selector: string): string {
  const match = new RegExp(`(^|\\n)${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{([^}]*)\\}`).exec(styles);
  expect(match, `missing rule ${selector}`).not.toBeNull();
  return match?.[2] ?? "";
}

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

  // jsdom has no layout engine, so the narrow-width contract is pinned on the stylesheet rules;
  // the rendered result at 390px is checked in a real browser (see the session evidence record).
  it("keeps header items whole when the topbar wraps at narrow widths", () => {
    expect(rule(".topbar")).toMatch(/flex-wrap:\s*wrap/);
    expect(rule(".topbar")).toMatch(/position:\s*relative/);
    expect(rule(".mode")).toMatch(/white-space:\s*nowrap/);
    expect(rule(".topbar .button")).toMatch(/white-space:\s*nowrap/);
    expect(rule(".principal-id")).toMatch(/white-space:\s*nowrap/);
    const popup = rule(".principal-id:hover::after, .principal-id:focus-visible::after");
    expect(popup).toMatch(/content:\s*attr\(data-full\)/);
    expect(popup).toMatch(/content:\s*attr\(data-full\)\s*\/\s*""/);
    expect(popup).toMatch(/max-width:\s*calc\(100% - 2\.5rem\)/);
    expect(popup).toMatch(/overflow-wrap:\s*anywhere/);
  });

  // Regression: at 390px table cells broke one letter per line because cells could wrap anywhere.
  it("keeps table cells to whole words and lets wide tables scroll inside their wrapper", () => {
    expect(rule("th, td")).toMatch(/overflow-wrap:\s*break-word/);
    expect(rule("th, td")).not.toMatch(/overflow-wrap:\s*anywhere/);
    expect(rule(".table-wrap")).toMatch(/overflow-x:\s*auto/);
    expect(rule(".content")).toMatch(/min-width:\s*0/);
  });

  it("stacks the menu above the content at phone widths so screens keep their width", () => {
    const phone = /@media \(max-width: 40rem\) \{([\s\S]*?)\n\}/.exec(styles)?.[1] ?? "";
    expect(phone).toMatch(/\.body \{ flex-direction: column; \}/);
    expect(phone).toMatch(/\.sidenav \{ width: auto;/);
    expect(phone).toMatch(/\.sidenav ul \{ display: flex; flex-wrap: wrap;/);
    expect(phone).toMatch(/\.fields \{ grid-template-columns: minmax\(0, 1fr\);/);
    expect(rule("select")).toMatch(/max-width:\s*100%/);
  });

  it("lets keyboard users reach each short ID before Sign out and exposes the full ID", () => {
    render(
      <Layout
        current={sectionFromHash("")}
        principal={{
          actorId: "442e1714-2861-5c1e-a4bf-3a79ea8cf400",
          tenantId: "00000000-0000-4000-8000-00000000000a",
          roles: ["analyst"],
        }}
        onSignOut={vi.fn()}
      />,
    );
    const banner = screen.getByRole("banner");
    const focusable = [...banner.querySelectorAll<HTMLElement>('button, [tabindex="0"]')];
    expect(focusable.map((el) => el.dataset.full ?? el.textContent)).toEqual([
      "Tenant 00000000-0000-4000-8000-00000000000a",
      "Actor 442e1714-2861-5c1e-a4bf-3a79ea8cf400",
      "Sign out",
    ]);
    for (const el of focusable.slice(0, 2)) {
      el.focus();
      expect(document.activeElement).toBe(el);
      expect(el.querySelector(".visually-hidden")?.textContent).toBe(el.dataset.full);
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
