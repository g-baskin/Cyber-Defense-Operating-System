export interface Section {
  id: string;
  label: string;
  summary: string;
}

/** Workspace sections. Data views arrive in later work packages (ENG-023 follow-ups). */
export const SECTIONS: readonly Section[] = [
  { id: "sources", label: "Sources", summary: "Registered telemetry sources and product profiles." },
  { id: "coverage", label: "Coverage", summary: "Expected, observed and required telemetry." },
  { id: "evidence", label: "Evidence", summary: "Evidence records behind each result." },
  { id: "detection", label: "Detection", summary: "Detection use cases and their telemetry needs." },
  { id: "compliance", label: "Compliance", summary: "Control mappings with evidence references." },
  { id: "ai-inventory", label: "AI inventory", summary: "Registered AI systems, models and owners." },
  { id: "agents", label: "Agents", summary: "Registered agents, tools and approvals." },
];

export const DEFAULT_SECTION_ID = "sources";

export function sectionFromHash(hash: string): Section {
  const id = hash.replace(/^#\/?/, "");
  return SECTIONS.find((section) => section.id === id) ?? (SECTIONS[0] as Section);
}
