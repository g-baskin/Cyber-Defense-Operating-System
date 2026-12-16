import { useState } from "react";
import { FILTERS, type ControlView, type FrameworkView } from "../api/types";
import { FilterSelect, List, PagedTable, useClient, usePaged } from "../components/common";

export function ComplianceScreen() {
  const client = useClient();
  const [framework, setFramework] = useState<string>(FILTERS.framework[0]);
  const [kind, setKind] = useState("");
  const frameworks = usePaged("frameworks", {}, (q) => client.frameworks(q));
  const controls = usePaged("controls", { framework, kind }, (q) => client.controls(q));
  return (
    <>
      <p className="note" role="note">
        <strong>Not a certification.</strong> These are reference control catalogs. Nothing on this page is a compliance
        assessment, attestation or certification, and no control is shown as met.
      </p>
      <section aria-labelledby="frameworks">
        <h2 id="frameworks">Catalogs</h2>
        <PagedTable<FrameworkView>
          what="catalogs"
          paged={frameworks}
          rowKey={(row) => row.framework}
          columns={[
            { header: "Catalog", cell: (row) => row.title },
            { header: "Version", cell: (row) => row.version },
            { header: "Controls", cell: (row) => row.control_count },
            { header: "Rights", cell: (row) => row.rights_status },
            { header: "Certification claim", cell: (row) => (row.certification_claim ? "Yes" : "None") },
          ]}
        />
      </section>
      <section aria-labelledby="controls">
        <h2 id="controls">Controls</h2>
        <div className="filters" role="group" aria-label="Control filters">
          <div className="filter">
            <label htmlFor="framework-select">Catalog</label>
            <select id="framework-select" value={framework} onChange={(event) => setFramework(event.target.value)}>
              {FILTERS.framework.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </div>
          <FilterSelect label="Kind" value={kind} options={FILTERS.control_kind} onChange={setKind} />
        </div>
        <PagedTable<ControlView>
          what="controls"
          paged={controls}
          rowKey={(row) => `${row.framework}:${row.id}`}
          columns={[
            { header: "ID", cell: (row) => <code>{row.id}</code> },
            { header: "Kind", cell: (row) => row.kind },
            { header: "Title", cell: (row) => row.title },
            { header: "Parent", cell: (row) => row.parent ?? "—" },
            { header: "Withdrawn", cell: (row) => (row.withdrawn ? <>Yes{row.withdrawn_to.length > 0 && <>, see <List items={row.withdrawn_to} /></>}</> : "No") },
          ]}
        />
      </section>
    </>
  );
}
