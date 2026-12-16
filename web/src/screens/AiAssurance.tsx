import type { AssetView, DimensionCoverage, Ratio } from "../api/types";
import { ErrorNotice, Fields, List, Loading, Table, useClient, useResource, Value, type Resource } from "../components/common";
import { hrefFor } from "../routes";

export function AiAssuranceScreen({ id }: { id: string | null }) {
  return (
    <>
      <p className="note" role="note">
        <strong>No conformance assessment.</strong> Frameworks are listed for reference mapping only. Nothing here rates,
        scores or certifies conformance; every requirement reads as not assessed.
      </p>
      <p className="note">Model, agent and tool execution is disabled in this release. Tools listed as gated cannot run.</p>
      {id === null ? <Overview /> : <AssetDetail id={id} />}
    </>
  );
}

function Section<T>({ id, title, resource, children }: { id: string; title: string; resource: Resource<T> | null; children: (data: T) => React.ReactNode }) {
  return (
    <section aria-labelledby={id}>
      <h2 id={id}>{title}</h2>
      {resource === null || resource.state === "loading" ? (
        <Loading what={title.toLowerCase()} />
      ) : resource.state === "error" ? (
        <ErrorNotice error={resource.error} />
      ) : (
        children(resource.data)
      )}
    </section>
  );
}

function Overview() {
  const client = useClient();
  const inventory = useResource("ai:inventory", () => client.aiInventory());
  const coverage = useResource("ai:coverage", () => client.aiCoverage());
  const evidence = useResource("ai:framework-evidence", () => client.aiFrameworkEvidence());
  const frameworks = useResource("ai:frameworks", () => client.aiFrameworks());
  return (
    <>
      <Section id="ai-inventory" title="Inventory" resource={inventory}>
        {(data) => (
          <>
            <p className={data.population_complete ? "" : "note"}>
              {data.population_complete
                ? "The inventory population is recorded as complete."
                : "The inventory is incomplete: counts below cover only what is registered and are not a full population."}
            </p>
            {data.assets.length === 0 ? (
              <p role="status" className="state empty">No AI assets are registered in your tenant. This is not proof that none are in use.</p>
            ) : (
              <Table<AssetView>
                caption="AI assets"
                rows={data.assets}
                rowKey={(row) => row.asset_id}
                columns={[
                  { header: "Asset", cell: (row) => <a href={hrefFor("ai-assurance", row.asset_id)}>{row.display_name}</a> },
                  { header: "Kind", cell: (row) => row.kind },
                  { header: "Lifecycle", cell: (row) => row.lifecycle },
                  { header: "Inventory state", cell: (row) => <Value value={row.inventory_state} /> },
                  { header: "Risk tier", cell: (row) => <Value value={row.risk_tier} /> },
                  { header: "Owner", cell: (row) => <Value value={row.owner_ref} empty="No owner recorded" /> },
                  { header: "Unknowns", cell: (row) => <List items={row.unknowns} /> },
                ]}
              />
            )}
            <h3>Unresolved and unknown</h3>
            <Fields
              rows={[
                ["Unknown models", <List key="m" items={data.unknown_models} />],
                ["Unknown memory stores", <List key="ms" items={data.unknown_memory_stores} />],
                ["Unresolved agents", <List key="a" items={data.unresolved_agents} />],
                ["Unresolved tools", <List key="t" items={data.unresolved_tools} />],
                ["Gated tools (execution disabled)", <List key="g" items={data.gated_tools} />],
              ]}
            />
          </>
        )}
      </Section>
      <Section id="ai-coverage" title="Telemetry coverage" resource={coverage}>
        {(data) => (
          <>
            <p className="hint">
              Records assessed {data.records_assessed}: accepted {data.accepted}, rejected {data.rejected}, quarantined{" "}
              {data.quarantined}. Evaluator {data.evaluator}.
            </p>
            {data.scope_note && <p className="hint">{data.scope_note}</p>}
            <Table<DimensionCoverage>
              caption="Coverage by dimension"
              rows={data.dimensions}
              rowKey={(row) => row.dimension}
              columns={[
                { header: "Dimension", cell: (row) => row.dimension },
                { header: "Observed", cell: (row) => <RatioText ratio={row.observed} /> },
                { header: "Population", cell: (row) => (row.population_known ? "Known" : <span className="unknown">Unknown ({row.population_reason})</span>) },
                { header: "All expected observed", cell: (row) => (row.population_known ? (row.all_expected_observed ? "Yes" : "No") : <span className="unknown">Cannot tell</span>) },
                { header: "Not observed", cell: (row) => row.not_observed_ids.length },
                { header: "Unknown", cell: (row) => row.unknown_ids.length },
                { header: "Defects", cell: (row) => row.defects },
              ]}
            />
          </>
        )}
      </Section>
      <Section id="ai-framework-evidence" title="Framework evidence" resource={evidence}>
        {(data) => (
          <>
            <p className="note">{data.disclaimer}</p>
            {data.statement && <p className="hint">{data.statement}</p>}
            <Fields
              rows={[
                ["Mapping", `${data.mapping_id} ${data.mapping_version} r${data.mapping_revision} (${data.mapping_review_status})`],
                ["Mapping eligible", data.mapping_eligible ? "Yes" : "No"],
                ["Use case fully linked", data.use_case_fully_linked ? "Yes" : "No"],
                ["Missing links", <List key="ml" items={data.missing_links} />],
                ["Evaluated", data.evaluated_at],
              ]}
            />
            {data.requirements.length === 0 ? (
              <p role="status" className="state empty">No mapped requirements returned.</p>
            ) : (
              <Table
                caption="Requirements and linked evidence"
                rows={data.requirements}
                rowKey={(row) => `${row.framework_id}:${row.identifier}`}
                columns={[
                  { header: "Framework", cell: (row) => `${row.framework_id} (${row.framework_status})` },
                  { header: "Requirement", cell: (row) => `${row.identifier} ${row.requirement}` },
                  { header: "Evidence state", cell: (row) => <Value value={row.evidence_state} /> },
                  { header: "Evidence", cell: (row) => <List items={row.evidence_ids} /> },
                  { header: "Conformance", cell: (row) => <>Not assessed{row.not_assessed_reason ? `: ${row.not_assessed_reason}` : ""}</> },
                ]}
              />
            )}
          </>
        )}
      </Section>
      <Section id="ai-frameworks" title="Framework register" resource={frameworks}>
        {(data) => (
          <>
            <p className="hint">
              Register {data.register_version}, retrieved {data.retrieved_on}. Draft and community documents are not final standards.
            </p>
            <Table
              caption="Registered frameworks"
              rows={data.items}
              rowKey={(row) => `${row.framework_id}:${row.document_id}`}
              columns={[
                { header: "Framework", cell: (row) => row.title },
                { header: "Publisher", cell: (row) => row.publisher },
                { header: "Edition", cell: (row) => row.edition },
                { header: "Status", cell: (row) => row.status },
                { header: "Handling", cell: (row) => (row.handling === "link_only" ? "Link only" : "Metadata only") },
                { header: "Mappable", cell: (row) => (row.mappable ? "Yes" : "No") },
                { header: "Conformance", cell: () => "Not assessed" },
              ]}
            />
          </>
        )}
      </Section>
    </>
  );
}

function RatioText({ ratio }: { ratio: Ratio }) {
  if (ratio.denominator === null) {
    return (
      <>
        {ratio.numerator} of <span className="unknown">unknown total</span>
      </>
    );
  }
  return (
    <>
      {ratio.numerator} of {ratio.denominator}
      {ratio.percent !== null && ` (${ratio.percent}%)`}
    </>
  );
}

function AssetDetail({ id }: { id: string }) {
  const client = useClient();
  const resource = useResource(`ai:asset:${id}`, () => client.aiAsset(id));
  return (
    <>
      <p>
        <a href={hrefFor("ai-assurance")}>Back to AI assurance</a>
      </p>
      {resource === null || resource.state === "loading" ? (
        <Loading what="AI asset" />
      ) : resource.state === "error" ? (
        <ErrorNotice error={resource.error} />
      ) : (
        <>
          <h2>{resource.data.display_name}</h2>
          <Fields
            rows={[
              ["Asset ID", <code key="id">{resource.data.asset_id}</code>],
              ["Kind", resource.data.kind],
              ["Lifecycle", resource.data.lifecycle],
              ["Inventory state", <Value key="s" value={resource.data.inventory_state} />],
              ["Risk tier", <Value key="r" value={resource.data.risk_tier} />],
              ["Owner", <Value key="o" value={resource.data.owner_ref} empty="No owner recorded" />],
              ["Data classes", <List key="d" items={resource.data.data_classes} />],
              ["Agent definitions", <List key="a" items={resource.data.agent_definition_ids} />],
              ["Tool definitions", <List key="t" items={resource.data.tool_definition_ids} />],
              ["Unknowns", <List key="u" items={resource.data.unknowns} />],
            ]}
          />
          <h3>Relations</h3>
          {resource.data.relations.length === 0 ? (
            <p className="muted">No relations recorded.</p>
          ) : (
            <ul>
              {resource.data.relations.map((relation, index) => (
                <li key={index}>
                  {Object.entries(relation)
                    .sort(([a], [b]) => a.localeCompare(b))
                    .map(([key, value]) => `${key}: ${value}`)
                    .join(", ")}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </>
  );
}
