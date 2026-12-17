import { useState } from "react";
import { HEALTH_FILTERS, type HealthAxisView, type HealthView } from "../api/types";
import { ErrorNotice, Fields, FilterSelect, List, Loading, PagedTable, Table, useClient, usePaged, useResource, Value } from "../components/common";
import { hrefFor } from "../routes";

const AXIS_ORDER = ["documented", "applicable", "configured", "accessible", "observed", "adequate", "tested"];

/** Axis states are a closed set; anything else is shown as received text, never as "yes". */
function AxisState({ state }: { state: string }) {
  if (state === "yes") return <>Yes</>;
  if (state === "no") return <>No</>;
  if (state === "not_applicable") return <>Not applicable</>;
  return <Value value={state} />;
}

function Axis({ axes, name }: { axes: HealthAxisView[]; name: string }) {
  const axis = axes.find((candidate) => candidate.name === name);
  return axis === undefined ? <span className="muted">Not reported</span> : <AxisState state={axis.state} />;
}

function Result({ health }: { health: HealthView }) {
  if (health.result_state === null) {
    return <>Not observed{health.unobserved_reason !== null && <> ({health.unobserved_reason})</>}</>;
  }
  if (health.result_state === "partial") {
    return <>Partial ({health.partial_reasons.length > 0 ? health.partial_reasons.join(", ") : "reason not recorded"})</>;
  }
  return <>{health.result_state === "complete" ? "Complete" : health.result_state}</>;
}

function Count({ value }: { value: number | null }) {
  return <Value value={value} />;
}

function Owner({ health }: { health: HealthView }) {
  if (health.owner.status === "unassigned") return <span className="muted">Unassigned</span>;
  return <Value value={health.owner.owner_id} />;
}

function Tallies({ counts }: { counts: Record<string, number> }) {
  return <List items={Object.entries(counts).map(([key, count]) => `${key.replace(/_/g, " ")} ${count}`)} />;
}

export function SourceHealthScreen({ id }: { id: string | null }) {
  return id === null ? <HealthList /> : <HealthDetail id={id} />;
}

function HealthList() {
  const client = useClient();
  const [resultState, setResultState] = useState("");
  const [ownerStatus, setOwnerStatus] = useState("");
  const paged = usePaged("source-health", { result_state: resultState, owner_status: ownerStatus }, (query) => client.sourceHealth(query));
  const withheld = paged.resource?.state === "ready" ? (paged.resource.data.withheld_above_clearance ?? 0) : 0;
  return (
    <>
      <p className="note">
        Health describes the sampled rows of the latest sealed assessment window only. Observed is not detection, and
        Tested stays unknown until test evidence exists.
      </p>
      <div className="filters" role="group" aria-label="Source health filters">
        <FilterSelect label="Result" value={resultState} options={HEALTH_FILTERS.result_state} onChange={setResultState} />
        <FilterSelect label="Owner status" value={ownerStatus} options={HEALTH_FILTERS.owner_status} onChange={setOwnerStatus} />
      </div>
      {withheld > 0 && (
        <p role="status" className="state withheld">
          {withheld} {withheld === 1 ? "assessment is" : "assessments are"} above your evidence clearance and withheld.
        </p>
      )}
      <PagedTable<HealthView>
        what="source health assessments"
        paged={paged}
        rowKey={(row) => row.source_id}
        columns={[
          { header: "Source", cell: (row) => <a href={hrefFor("source-health", row.source_id)}><code>{row.source_id}</code></a> },
          { header: "Result", cell: (row) => <Result health={row} /> },
          { header: "Observed", cell: (row) => <Axis axes={row.axes} name="observed" /> },
          { header: "Adequate", cell: (row) => <Axis axes={row.axes} name="adequate" /> },
          { header: "Tested", cell: (row) => <Axis axes={row.axes} name="tested" /> },
          { header: "Events assessed", cell: (row) => <Count value={row.events_assessed} /> },
          { header: "Quarantined", cell: (row) => <Count value={row.events_quarantined} /> },
          { header: "Owner", cell: (row) => <Owner health={row} /> },
        ]}
      />
    </>
  );
}

function HealthDetail({ id }: { id: string }) {
  const client = useClient();
  const resource = useResource(`source-health:${id}`, () => client.sourceHealthOf(id));
  return (
    <>
      <p>
        <a href={hrefFor("source-health")}>Back to source health</a>
      </p>
      {resource === null || resource.state === "loading" ? (
        <Loading what="source health" />
      ) : resource.state === "error" ? (
        <ErrorNotice error={resource.error} />
      ) : (
        <HealthRecord health={resource.data} />
      )}
    </>
  );
}

function HealthRecord({ health }: { health: HealthView }) {
  const axes = [...health.axes].sort((a, b) => AXIS_ORDER.indexOf(a.name) - AXIS_ORDER.indexOf(b.name));
  const required = health.required_present;
  return (
    <>
      <h2>
        Source <code>{health.source_id}</code>
      </h2>
      <Fields
        rows={[
          ["Inventory record", <a key="s" href={hrefFor("sources", health.source_id)}>Open source</a>],
          ["Result", <Result key="r" health={health} />],
          ["Event family", <Value key="f" value={health.event_family} />],
          ["Window", `${health.window_start} to ${health.window_end}`],
          ["Reference time", health.reference_time],
          ["Events assessed", <Count key="a" value={health.events_assessed} />],
          ["Events accepted", <Count key="c" value={health.events_accepted} />],
          ["Events quarantined", <Count key="q" value={health.events_quarantined} />],
          ["First seen", <Value key="fs" value={health.first_seen} />],
          ["Last seen", <Value key="ls" value={health.last_seen} />],
          ["Required fields present", required === null ? <Value key="rp" value={null} /> : `${required.numerator} of ${required.denominator ?? "unknown"}${required.percent !== null ? ` (${required.percent}%)` : ""}`],
          ["Owner", <Owner key="o" health={health} />],
          ["Classification", health.classification],
          ["Evidence", <a key="e" href={hrefFor("evidence", health.evidence_id)}><code>{health.evidence_id}</code></a>],
          ["Sealed", health.sealed_at],
          ["Seal verified on read", health.integrity_verified === null ? <span key="i" className="muted">Not reported</span> : health.integrity_verified ? "Yes" : "No"],
          ["Versions", <List key="v" items={Object.entries(health.versions).filter(([key]) => !key.endsWith("_digest")).map(([key, value]) => `${key.replace(/_/g, " ")} ${value}`)} />],
        ]}
      />
      <h2>Assessment axes</h2>
      <Table
        caption="Seven axes; unknown means not determined, not failed"
        rowKey={(row) => row.name}
        rows={axes}
        columns={[
          { header: "Axis", cell: (row) => row.name },
          { header: "State", cell: (row) => <AxisState state={row.state} /> },
          { header: "Reason", cell: (row) => row.reason.replace(/_/g, " ") },
        ]}
      />
      <h2>Field quality</h2>
      <Table
        caption="Counts over sampled rows"
        rowKey={(row) => row.path}
        rows={health.field_classes}
        columns={[
          { header: "Field", cell: (row) => <code>{row.path}</code> },
          { header: "Requirement", cell: (row) => row.conditionality },
          { header: "Counts", cell: (row) => <Tallies counts={row.counts} /> },
        ]}
      />
      <h2>Event time</h2>
      <Fields
        rows={[
          ["Time classes", <Tallies key="c" counts={health.event_time_classes} />],
          ["Time flags", <Tallies key="f" counts={health.time_flags} />],
        ]}
      />
      <h2>Limitations</h2>
      {health.limitations.length === 0 ? (
        <p className="muted">None recorded.</p>
      ) : (
        <ul>
          {health.limitations.map((limitation) => (
            <li key={limitation}>{limitation}</li>
          ))}
        </ul>
      )}
    </>
  );
}
