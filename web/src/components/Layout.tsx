import { useEffect, useRef, type MouseEvent, type ReactNode } from "react";
import { SECTIONS, type Section } from "../routes";

export interface LayoutProps {
  current: Section;
  /** Untrusted identity text from the API; rendered as text only. */
  principalLabel: string;
  onSignOut: () => void;
  children?: ReactNode;
}

export function Layout({ current, principalLabel, onSignOut, children }: LayoutProps) {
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
        <span className="principal" data-testid="principal">
          {principalLabel}
        </span>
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
