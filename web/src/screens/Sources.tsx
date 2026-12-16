import { useState } from "react";
import { FILTERS, type OwnerHistoryView, type SourceView } from "../api/types";
import { ErrorNotice, Fields, FilterSelect, Loading, PagedTable, useClient, usePaged, useResource, Value } from "../components/common";
import { hrefFor } from "../routes";

function Owner({ source }: { source: SourceView }) {
  if (source.owner_status === "unassigned") return <span className="muted">Unassigned</span>;
  return <Value value={source.owner_id} />;
}

export function SourcesScreen({ id }: { id: string | null }) {
  return id === null ? <SourceList /> : <SourceDetail id={id} />;
}

function SourceList() {
  const client = useClient();
  const [eligibility, setEligibility] = useState("");
  const [ownerStatus, setOwnerStatus] = useState("");
  const [resolution, setResolution] = useState("");
  const [format, setFormat] = useState("");
  const paged = usePaged(
    "sources",
    { eligibility, owner_status: ownerStatus, resolution, source_format: format },
    (query) => client.sources(query),
  );
  return (
    <>
      <div className="filters" role="group" aria-label="Source filters">
        <FilterSelect label="Eligibility" value={eligibility} options={FILTERS.eligibility} onChange={setEligibility} />
        <FilterSelect label="Owner status" value={ownerStatus} options={FILTERS.owner_status} onChange={setOwnerStatus} />
        <FilterSelect label="Resolution" value={resolution} options={FILTERS.resolution} onChange={setResolution} />
        <FilterSelect label="Format" value={format} options={FILTERS.source_format} onChange={setFormat} />
      </div>
      <PagedTable<SourceView>
        what="sources"
        paged={paged}
        rowKey={(row) => row.source_id}
        columns={[
          { header: "Name", cell: (row) => <a href={hrefFor("sources", row.source_id)}>{row.display_name}</a> },
          { header: "Profile", cell: (row) => `${row.profile_id} r${row.profile_revision}` },
          { header: "Format", cell: (row) => row.source_format },
          { header: "Resolution", cell: (row) => <Value value={row.resolution} /> },
          { header: "Eligibility", cell: (row) => <Value value={row.eligibility} /> },
          { header: "Owner", cell: (row) => <Owner source={row} /> },
        ]}
      />
    </>
  );
}

function SourceDetail({ id }: { id: string }) {
  const client = useClient();
  const resource = useResource(`source:${id}`, () => client.source(id));
  return (
    <>
      <p>
        <a href={hrefFor("sources")}>Back to sources</a>
      </p>
      {resource === null || resource.state === "loading" ? (
        <Loading what="source" />
      ) : resource.state === "error" ? (
        <ErrorNotice error={resource.error} />
      ) : (
        <>
          <h2>{resource.data.display_name}</h2>
          <Fields
            rows={[
              ["Source ID", <code key="id">{resource.data.source_id}</code>],
              ["Connector", `${resource.data.connector_id} (capability ${resource.data.capability_version})`],
              ["Environment", resource.data.environment],
              ["Profile", `${resource.data.profile_id} revision ${resource.data.profile_revision}`],
              ["Format", resource.data.source_format],
              ["Origin", resource.data.origin],
              ["Resolution", <Value key="r" value={resource.data.resolution} />],
              ["Resolution evidence", resource.data.has_resolution_evidence ? "Recorded" : "None recorded"],
              ["Eligibility", <Value key="e" value={resource.data.eligibility} />],
              ["Eligibility reason", resource.data.eligibility_reason],
              ["Owner", <Owner key="o" source={resource.data} />],
              ["Created", resource.data.created_at],
              ["Updated", resource.data.updated_at],
            ]}
          />
          <OwnerHistory id={resource.data.source_id} />
        </>
      )}
    </>
  );
}

function OwnerHistory({ id }: { id: string }) {
  const client = useClient();
  const paged = usePaged("owner-history:" + id, {}, (query) => client.ownerHistory(id, query));
  return (
    <section aria-labelledby="owner-history">
      <h2 id="owner-history">Owner history</h2>
      <p className="hint">Visible to tenant administrators only.</p>
      <PagedTable<OwnerHistoryView>
        what="owner history entries"
        paged={paged}
        rowKey={(row) => String(row.sequence)}
        columns={[
          { header: "Sequence", cell: (row) => row.sequence },
          { header: "Action", cell: (row) => row.action },
          { header: "Owner", cell: (row) => <Value value={row.owner_id} empty="None" /> },
          { header: "Recorded by", cell: (row) => <code>{row.actor_id}</code> },
          { header: "Recorded at", cell: (row) => row.recorded_at },
        ]}
      />
    </section>
  );
}
