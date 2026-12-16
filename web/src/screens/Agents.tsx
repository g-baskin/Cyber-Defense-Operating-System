import { useState } from "react";
import { FILTERS, type DefinitionView } from "../api/types";
import { FilterSelect, PagedTable, useClient, usePaged, Value } from "../components/common";

export function AgentsScreen() {
  const client = useClient();
  const [kind, setKind] = useState("");
  const [status, setStatus] = useState("");
  const paged = usePaged("agents", { kind, status }, (q) => client.agents(q));
  return (
    <>
      <p className="note">Registry definitions only. Agent, skill and tool execution is disabled in this release.</p>
      <div className="filters" role="group" aria-label="Definition filters">
        <FilterSelect label="Kind" value={kind} options={FILTERS.agent_kind} onChange={setKind} />
        <FilterSelect label="Review status" value={status} options={FILTERS.agent_status} onChange={setStatus} />
      </div>
      <PagedTable<DefinitionView>
        what="definitions"
        paged={paged}
        rowKey={(row) => `${row.definition_id}:${row.revision}`}
        columns={[
          { header: "Definition", cell: (row) => <code>{row.definition_id}</code> },
          { header: "Kind", cell: (row) => row.kind },
          { header: "Version", cell: (row) => `${row.version} r${row.revision}` },
          { header: "Review status", cell: (row) => row.review_status },
          { header: "Execution", cell: (row) => (row.execution_enabled ? "Enabled (unexpected in this release)" : "Disabled") },
          { header: "Risk tier", cell: (row) => <Value value={row.risk_tier} /> },
          { header: "Description", cell: (row) => row.description },
        ]}
      />
    </>
  );
}
