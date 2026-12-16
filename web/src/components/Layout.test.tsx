import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import { SECTIONS, sectionFromHash } from "../routes";
import { Layout } from "./Layout";
import { SignIn } from "./SignIn";

const HOSTILE = '<img src=x onerror="alert(1)"><script>alert(2)</script>';

afterEach(cleanup);

describe("Layout", () => {
  it("exposes every section as a keyboard-reachable link", () => {
    render(<Layout current={sectionFromHash("#/coverage")} principalLabel="actor" onSignOut={vi.fn()} />);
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
    render(<Layout current={sectionFromHash("#/agents")} principalLabel="actor" onSignOut={vi.fn()} />);
    expect(screen.getByRole("link", { name: "Skip to content" }).getAttribute("href")).toBe("#main");
    expect(document.activeElement).toBe(screen.getByRole("heading", { level: 1, name: "Agents" }));
  });

  it("skip link focuses main content without changing the routed section", () => {
    window.location.hash = "#/compliance";
    render(
      <Layout current={sectionFromHash(window.location.hash)} principalLabel="actor" onSignOut={vi.fn()} />,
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

  it("renders untrusted principal text as inert text", () => {
    const { container } = render(
      <Layout current={sectionFromHash("")} principalLabel={HOSTILE} onSignOut={vi.fn()} />,
    );
    expect(screen.getByTestId("principal").textContent).toBe(HOSTILE);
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
