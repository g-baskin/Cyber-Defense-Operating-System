import { useState } from "react";
import { FILTERS, type MappingSummary, type ProfileSummary } from "../api/types";
import { FilterSelect, List, PagedTable, useClient, usePaged } from "../components/common";

function Revision({ status }: { status: string }) {
  return <span className={status === "approved" ? "status-approved" : "status-other"}>{status}</span>;
}

export function CatalogScreen() {
  const client = useClient();
  const [profileStatus, setProfileStatus] = useState("");
  const [family, setFamily] = useState("");
  const [mappingStatus, setMappingStatus] = useState("");
  const profiles = usePaged("profiles", { status: profileStatus, event_family: family }, (q) => client.profiles(q));
  const mappings = usePaged("mappings", { status: mappingStatus }, (q) => client.mappings(q));
  return (
    <>
      <p className="hint">Every revision is listed with its review status. Only approved revisions are in effect.</p>
      <section aria-labelledby="profiles">
        <h2 id="profiles">Profiles</h2>
        <div className="filters" role="group" aria-label="Profile filters">
          <FilterSelect label="Profile status" value={profileStatus} options={FILTERS.catalog_status} onChange={setProfileStatus} />
          <FilterSelect label="Event family" value={family} options={FILTERS.event_family} onChange={setFamily} />
        </div>
        <PagedTable<ProfileSummary>
          what="profiles"
          paged={profiles}
          rowKey={(row) => `${row.profile_id}:${row.revision}`}
          columns={[
            { header: "Profile", cell: (row) => <code>{row.profile_id}</code> },
            { header: "Revision", cell: (row) => row.revision },
            { header: "Status", cell: (row) => <Revision status={row.status} /> },
            { header: "Product", cell: (row) => `${row.vendor} ${row.product}` },
            { header: "Event family", cell: (row) => row.event_family },
            { header: "Fields", cell: (row) => row.field_count },
            { header: "Synthetic", cell: (row) => (row.synthetic ? "Yes" : "No") },
            { header: "Limitations", cell: (row) => <List items={row.limitations} /> },
          ]}
        />
      </section>
      <section aria-labelledby="mappings">
        <h2 id="mappings">Mappings</h2>
        <div className="filters" role="group" aria-label="Mapping filters">
          <FilterSelect label="Mapping status" value={mappingStatus} options={FILTERS.catalog_status} onChange={setMappingStatus} />
        </div>
        <PagedTable<MappingSummary>
          what="mappings"
          paged={mappings}
          rowKey={(row) => `${row.mapping_id}:${row.revision}`}
          columns={[
            { header: "Mapping", cell: (row) => <code>{row.mapping_id}</code> },
            { header: "Revision", cell: (row) => row.revision },
            { header: "Status", cell: (row) => <Revision status={row.status} /> },
            { header: "Profile", cell: (row) => `${row.profile_id} r${row.profile_revision}` },
            { header: "Target", cell: (row) => `${row.target_schema} ${row.target_version} / ${row.target_class}` },
            { header: "Mapped fields", cell: (row) => row.field_mapping_count },
            { header: "Unmapped paths", cell: (row) => row.unmapped_native_path_count },
            { header: "Limitations", cell: (row) => <List items={row.limitations} /> },
          ]}
        />
      </section>
    </>
  );
}
