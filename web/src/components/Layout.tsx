import { useEffect, useRef, type MouseEvent, type ReactNode } from "react";
import { SECTIONS, type Section } from "../routes";

export interface PrincipalView {
  actorId: string;
  tenantId: string;
  roles: string[];
}

export interface LayoutProps {
  current: Section;
  /** Untrusted identity from the API; rendered as text only. */
  principal: PrincipalView;
  onSignOut: () => void;
  children?: ReactNode;
}

export function Layout({ current, principal, onSignOut, children }: LayoutProps) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const mainRef = useRef<HTMLElement>(null);

  // The URL hash carries the route, so the skip link moves focus without navigating.
  function skipToContent(event: MouseEvent<HTMLAnchorElement>) {
    event.preventDefault();
    mainRef.current?.focus();
  }

  useEffect(() => {
    headingRef.current?.focus();
  }, [current.id]);

  return (
    <div className="shell">
      <a className="skip-link" href="#main" onClick={skipToContent}>
        Skip to content
      </a>
      <header className="topbar">
        <span className="brand">CDOS</span>
        <span className="mode">Synthetic evaluation</span>
        <div className="principal" data-testid="principal">
          <span className="principal-role">{roleLabel(principal.roles)}</span>
          <span className="principal-ids">
            <PrincipalId label="Tenant" id={principal.tenantId} />
            <PrincipalId label="Actor" id={principal.actorId} />
          </span>
        </div>
        <button type="button" className="button secondary" onClick={onSignOut}>
          Sign out
        </button>
      </header>
      <div className="body">
        <nav className="sidenav" aria-label="Workspace">
          <ul>
            {SECTIONS.map((section) => (
              <li key={section.id}>
                <a
                  href={`#/${section.id}`}
                  aria-current={section.id === current.id ? "page" : undefined}
                >
                  {section.label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <main id="main" ref={mainRef} className="content" tabIndex={-1}>
          <h1 ref={headingRef} tabIndex={-1}>
            {current.label}
          </h1>
          <p className="summary">{current.summary}</p>
          {children ?? (
            <p className="notice">
              This view is not built yet. No data is shown, which is not the same as no data.
            </p>
          )}
        </main>
      </div>
    </div>
  );
}

// Full IDs stay available on hover; the header shows only a distinguishing tail.
export function shortId(id: string): string {
  return id.length > 8 ? `…${id.slice(-6)}` : id;
}

export function roleLabel(roles: string[]): string {
  if (roles.length === 0) return "No role";
  return roles.map((role) => role.charAt(0).toUpperCase() + role.slice(1).replace(/_/g, " ")).join(", ");
}

// Focusable so keyboard users get the full ID too; screen readers read the full ID only.
function PrincipalId({ label, id }: { label: string; id: string }) {
  return (
    <span className="principal-id" tabIndex={0} data-full={`${label} ${id}`}>
      <span aria-hidden="true">
        {label} {shortId(id)}
      </span>
      <span className="visually-hidden">
        {label} {id}
      </span>
    </span>
  );
}
