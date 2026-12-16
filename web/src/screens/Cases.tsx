import { useState } from "react";
import { CASE_FILTERS, type CaseSummaryView, type TimelineItemView } from "../api/types";
import { isObject } from "../api/shape";
import { ErrorNotice, Fields, FilterSelect, List, Loading, PagedTable, Table, useClient, usePaged, useResource, Value } from "../components/common";
import { hrefFor } from "../routes";

const MASKED = "[masked]";

export function CasesScreen({ id }: { id: string | null }) {
  return (
    <>
      <p className="note">Read-only. Cases are opened and updated elsewhere; verdicts proposed by an agent are not decisions until a person reviews them.</p>
      {id === null ? <CaseList /> : <CaseDetail id={id} />}
    </>
  );
}

function CaseList() {
  const client = useClient();
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  // The cases list endpoint has no server filters; these narrow the loaded page only.
  const paged = usePaged("cases", {}, (query) => client.cases(query));
  const filtered =
    paged.resource?.state === "ready"
      ? {
          ...paged,
          resource: {
            state: "ready" as const,
            data: {
              ...paged.resource.data,
              items: paged.resource.data.items.filter((row) => (severity === "" || row.severity === severity) && (status === "" || row.status === status)),
            },
          },
        }
      : paged;
  return (
    <>
      <div className="filters" role="group" aria-label="Case filters (this page)">
        <FilterSelect label="Severity" value={severity} options={CASE_FILTERS.severity} onChange={setSeverity} />
        <FilterSelect label="Status" value={status} options={CASE_FILTERS.status} onChange={setStatus} />
      </div>
      <PagedTable<CaseSummaryView>
        what="cases"
        paged={filtered}
        rowKey={(row) => row.case_id}
        columns={[
          { header: "Case", cell: (row) => <a href={hrefFor("cases", row.case_id)}>{row.title}</a> },
          { header: "Severity", cell: (row) => row.severity },
          { header: "Status", cell: (row) => row.status },
          { header: "Opened", cell: (row) => row.created_at },
        ]}
      />
    </>
  );
}

/** Reads a document field as text. Masked or absent fields under redaction show as withheld. */
function Field({ value, redacted }: { value: unknown; redacted: boolean }) {
  if (value === MASKED || (redacted && value === undefined)) return <span className="muted">Withheld (redacted)</span>;
  if (value === undefined || value === null || value === "") return <span className="muted">Not recorded</span>;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return <>{String(value)}</>;
  return <code>{JSON.stringify(value)}</code>;
}

function records(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value.filter(isObject) : [];
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function CaseDetail({ id }: { id: string }) {
  const client = useClient();
  const resource = useResource(`case:${id}`, () => client.caseDetail(id));
  return (
    <>
      <p>
        <a href={hrefFor("cases")}>Back to cases</a>
      </p>
      {resource === null || resource.state === "loading" ? (
        <Loading what="case" />
      ) : resource.state === "error" ? (
        <ErrorNotice error={resource.error} />
      ) : (
        <CaseBody id={id} redacted={resource.data.redacted} document={resource.data.document} />
      )}
    </>
  );
}

function CaseBody({ id, redacted, document }: { id: string; redacted: boolean; document: Record<string, unknown> }) {
  const header = isObject(document.case) ? document.case : {};
  const title = typeof header.title === "string" && header.title !== MASKED ? header.title : "Case";
  return (
    <>
      <h2>{title}</h2>
      {redacted && (
        <p className="note" role="status">
          Some fields are withheld at your clearance. Withheld values are shown as withheld, not as empty.
        </p>
      )}
      <Fields
        rows={[
          ["Case ID", <code key="id">{id}</code>],
          ["Severity", <Field key="sev" value={header.severity} redacted={redacted} />],
          ["Status", <Field key="st" value={header.status} redacted={redacted} />],
          ["Owner", <Field key="ow" value={header.owner_label} redacted={redacted} />],
          ["Linked findings", <List key="f" items={strings(document.findings)} />],
          ["Linked evidence digests", <List key="e" items={strings(document.evidence)} />],
        ]}
      />
      <h3>Alerts</h3>
      {records(document.alerts).length === 0 ? (
        <p className="muted">No alerts recorded on this case.</p>
      ) : (
        <Table
          caption="Alerts"
          rows={records(document.alerts)}
          rowKey={(row) => JSON.stringify(row)}
          columns={[
            { header: "Alert", cell: (row) => <Field value={row.title} redacted={redacted} /> },
            { header: "Severity", cell: (row) => <Field value={row.severity} redacted={redacted} /> },
            { header: "Technique", cell: (row) => <Field value={row.technique_id} redacted={redacted} /> },
            { header: "Use case", cell: (row) => <Field value={row.use_case_id} redacted={redacted} /> },
            { header: "Observed", cell: (row) => <Field value={row.observed_at} redacted={redacted} /> },
          ]}
        />
      )}
      <h3>Verdicts</h3>
      {records(document.verdicts).length === 0 ? (
        <p className="muted">No verdicts recorded.</p>
      ) : (
        <Table
          caption="Verdicts"
          rows={records(document.verdicts)}
          rowKey={(row) => String(row.ordinal)}
          columns={[
            { header: "#", cell: (row) => <Field value={row.ordinal} redacted={redacted} /> },
            { header: "Determination", cell: (row) => <Field value={row.determination} redacted={redacted} /> },
            { header: "Confidence", cell: (row) => <Field value={row.confidence} redacted={redacted} /> },
            { header: "State", cell: (row) => <Field value={row.state} redacted={redacted} /> },
            {
              header: "Author",
              cell: (row) =>
                row.author_kind === "agent" ? (
                  <>Agent proposal{typeof row.agent === "string" ? ` (${row.agent})` : ""}{row.reviewer ? "" : ", not reviewed by a person"}</>
                ) : (
                  <Field value={row.author_kind} redacted={redacted} />
                ),
            },
            { header: "Rationale", cell: (row) => <Field value={row.rationale_summary} redacted={redacted} /> },
          ]}
        />
      )}
      <Timeline id={id} />
    </>
  );
}

function Timeline({ id }: { id: string }) {
  const client = useClient();
  const paged = usePaged(`case-timeline:${id}`, {}, (query) => client.caseTimeline(id, query));
  return (
    <section aria-labelledby="case-timeline">
      <h3 id="case-timeline">Timeline</h3>
      <PagedTable<TimelineItemView>
        what="timeline entries"
        paged={paged}
        rowKey={(row) => String(row.sequence)}
        columns={[
          { header: "#", cell: (row) => row.sequence },
          { header: "Event", cell: (row) => row.kind },
          { header: "Actor", cell: (row) => `${row.actor_kind}${row.actor ? ` ${row.actor}` : ""}` },
          { header: "Value", cell: (row) => <Value value={row.value === MASKED ? null : row.value} empty={row.value === MASKED ? "Withheld (redacted)" : "None"} /> },
          { header: "Reference", cell: (row) => <Value value={row.ref} empty="None" /> },
        ]}
      />
    </section>
  );
}
