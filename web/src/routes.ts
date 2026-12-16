export type SectionId =
  | "sources"
  | "catalog"
  | "evidence"
  | "jobs"
  | "attack"
  | "detection"
  | "compliance"
  | "agents"
  | "ai-assurance"
  | "cases"
  | "source-health"
  | "coverage"
  | "findings";

export interface Section {
  id: SectionId;
  label: string;
  summary: string;
  /** False for reserved views with no API endpoint yet. */
  available: boolean;
}

/**
 * The cases read API (ENG-036b) is not merged yet. The Cases screen is built and tested against
 * its provisional OpenAPI contract; set this to true when that API is served on main.
 */
export const CASES_API_ENABLED = false;

export const SECTIONS: readonly Section[] = [
  { id: "sources", label: "Sources", summary: "Inventoried telemetry sources in your tenant.", available: true },
  { id: "catalog", label: "Catalog", summary: "Product profiles and mappings with their revision status.", available: true },
  { id: "evidence", label: "Evidence", summary: "Sealed evidence records, shown with redactions applied.", available: true },
  { id: "jobs", label: "Jobs", summary: "Assessment job summaries.", available: true },
  { id: "attack", label: "ATT&CK", summary: "Pinned MITRE ATT&CK tactics and techniques.", available: true },
  { id: "detection", label: "Detection", summary: "Detection use case requirements. These are not validated detections.", available: true },
  { id: "compliance", label: "Compliance", summary: "Control catalogs for reference mapping.", available: true },
  { id: "agents", label: "Agents", summary: "Registered agent, skill and tool definitions.", available: true },
  { id: "ai-assurance", label: "AI assurance", summary: "AI inventory, telemetry coverage and framework evidence for your tenant.", available: true },
  { id: "cases", label: "Cases", summary: "Investigation cases with alerts, verdicts and timeline (read-only).", available: CASES_API_ENABLED },
  { id: "source-health", label: "Source health", summary: "Field health and source status.", available: false },
  { id: "coverage", label: "Coverage", summary: "Expected, observed and required telemetry.", available: false },
  { id: "findings", label: "Findings", summary: "Assessment findings.", available: false },
];

export interface Route {
  section: Section;
  /** Untrusted identifier from the URL; validated by the client before use. */
  id: string | null;
}

export function parseRoute(hash: string): Route {
  const [first = "", ...rest] = hash.replace(/^#\/?/, "").split("/");
  const section = SECTIONS.find((candidate) => candidate.id === first) ?? (SECTIONS[0] as Section);
  const raw = section.id === first ? rest.join("/") : "";
  let id: string | null = null;
  if (raw !== "") {
    try {
      id = decodeURIComponent(raw);
    } catch {
      id = null;
    }
  }
  return { section, id };
}

export function sectionFromHash(hash: string): Section {
  return parseRoute(hash).section;
}

export function hrefFor(section: SectionId, id?: string): string {
  return id === undefined ? `#/${section}` : `#/${section}/${encodeURIComponent(id)}`;
}
