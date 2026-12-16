import { ErrorNotice, Fields, Loading, LookupForm, Table, useClient, useLookup, useResource, Value } from "../components/common";
import { hrefFor } from "../routes";

export function EvidenceScreen({ id }: { id: string | null }) {
  const client = useClient();
  const lookup = useLookup("evidence", id);
  const resource = useResource(id === null ? null : `evidence:${id}:${lookup.attempt}`, () => client.evidence(id ?? ""));
  return (
    <>
      <LookupForm
        key={id ?? ""}
        label="Evidence ID"
        initial={id ?? ""}
        hint="Evidence is opened by its identifier, for example from a job."
        onSubmit={lookup.submit}
      />
      {resource === null ? null : resource.state === "loading" ? (
        <Loading what="evidence" />
      ) : resource.state === "error" ? (
        <ErrorNotice error={resource.error} />
      ) : (
        <>
          <h2>Evidence record</h2>
          <Fields
            rows={[
              ["Evidence ID", <code key="id">{resource.data.evidence_id}</code>],
              ["Kind", resource.data.kind],
              ["Classification", <strong key="c">{resource.data.classification}</strong>],
              ["Redaction", resource.data.redaction_state === "redacted" ? "Redacted" : "Not redacted"],
              ["Redaction rule set", <Value key="rs" value={resource.data.redaction_ruleset} />],
              ["Version", resource.data.version],
              ["Job", <a key="j" href={hrefFor("jobs", resource.data.job_id)}>{resource.data.job_id}</a>],
              ["Source reference", resource.data.source_ref],
              ["Window", `${resource.data.window_start} to ${resource.data.window_end}`],
              ["Sealed at", resource.data.sealed_at],
              ["Retention", resource.data.retention_class],
              ["Legal hold", resource.data.legal_hold ? "Yes" : "No"],
              ["Schema / profile / mapping", `${resource.data.schema_version} / ${resource.data.profile_version} / ${resource.data.mapping_version}`],
              ["Content digest", <code key="d">{resource.data.content_digest}</code>],
              ["Supersedes", <Value key="s" value={resource.data.supersedes_id} empty="None" />],
            ]}
          />
          <h3>Redactions</h3>
          {resource.data.redactions.length === 0 ? (
            <p className="muted">No redactions were applied.</p>
          ) : (
            <Table
              caption="Withheld content"
              rowKey={(row) => `${row.path}:${row.transform}`}
              rows={resource.data.redactions}
              columns={[
                { header: "Path", cell: (row) => <code>{row.path}</code> },
                { header: "Treatment", cell: (row) => (row.transform === "drop" ? "Withheld (removed)" : row.transform === "mask" ? "Withheld (masked)" : "Withheld (hashed)") },
                { header: "Classification", cell: (row) => row.classification },
              ]}
            />
          )}
          <h3>Content</h3>
          <p className="hint">Shown as stored after redaction. Masked values read [masked]; removed fields are absent.</p>
          <pre className="content" tabIndex={0} aria-label="Evidence content">
            {JSON.stringify(resource.data.content, null, 2)}
          </pre>
        </>
      )}
    </>
  );
}
