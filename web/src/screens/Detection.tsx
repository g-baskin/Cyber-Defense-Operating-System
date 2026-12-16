import { useState } from "react";
import { FILTERS, type UseCaseSummary } from "../api/types";
import { FilterSelect, List, PagedTable, useClient, usePaged } from "../components/common";

export function DetectionScreen() {
  const client = useClient();
  const [status, setStatus] = useState("");
  const [family, setFamily] = useState("");
  const paged = usePaged("usecases", { status, event_family: family }, (q) => client.useCases(q));
  return (
    <>
      <p className="note">Use cases state telemetry requirements. A listed use case is not a deployed or validated detection.</p>
      <div className="filters" role="group" aria-label="Use case filters">
        <FilterSelect label="Review status" value={status} options={FILTERS.catalog_status} onChange={setStatus} />
        <FilterSelect label="Event family" value={family} options={FILTERS.event_family} onChange={setFamily} />
      </div>
      <PagedTable<UseCaseSummary>
        what="use cases"
        paged={paged}
        rowKey={(row) => `${row.use_case_id}:${row.revision}`}
        columns={[
          { header: "Use case", cell: (row) => row.title },
          { header: "ID", cell: (row) => <code>{row.use_case_id}</code> },
          { header: "Review status", cell: (row) => row.status },
          { header: "Objective", cell: (row) => row.objective },
          { header: "Event families", cell: (row) => <List items={row.event_families} /> },
          { header: "Techniques", cell: (row) => <List items={row.techniques} /> },
          { header: "Limitations", cell: (row) => <List items={row.limitations} /> },
        ]}
      />
    </>
  );
}
