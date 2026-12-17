import { NotYetAvailable } from "../components/common";
import { CASES_API_ENABLED, type Route } from "../routes";
import { AgentsScreen } from "./Agents";
import { AiAssuranceScreen } from "./AiAssurance";
import { CasesScreen } from "./Cases";
import { AttackScreen } from "./Attack";
import { CatalogScreen } from "./Catalog";
import { ComplianceScreen } from "./Compliance";
import { DetectionScreen } from "./Detection";
import { EvidenceScreen } from "./Evidence";
import { JobsScreen } from "./Jobs";
import { SourceHealthScreen } from "./SourceHealth";
import { SourcesScreen } from "./Sources";

export function Screen({ route }: { route: Route }) {
  switch (route.section.id) {
    case "sources":
      return <SourcesScreen id={route.id} />;
    case "catalog":
      return <CatalogScreen />;
    case "evidence":
      return <EvidenceScreen id={route.id} />;
    case "jobs":
      return <JobsScreen id={route.id} />;
    case "attack":
      return <AttackScreen id={route.id} />;
    case "detection":
      return <DetectionScreen />;
    case "compliance":
      return <ComplianceScreen />;
    case "agents":
      return <AgentsScreen />;
    case "ai-assurance":
      return <AiAssuranceScreen id={route.id} />;
    case "cases":
      return CASES_API_ENABLED ? <CasesScreen id={route.id} /> : <NotYetAvailable />;
    case "source-health":
      return <SourceHealthScreen id={route.id} />;
    case "coverage":
    case "findings":
      return <NotYetAvailable />;
  }
}
