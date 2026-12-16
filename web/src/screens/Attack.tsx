import type { TacticView } from "../api/types";
import { ErrorNotice, Fields, List, Loading, LookupForm, PagedTable, useClient, usePaged, useResource, Value } from "../components/common";
import { hrefFor } from "../routes";

export function AttackScreen({ id }: { id: string | null }) {
  const client = useClient();
  const tactics = usePaged("tactics", {}, (q) => client.tactics(q));
  const technique = useResource(id === null ? null : `technique:${id}`, () => client.technique(id ?? ""));
  return (
    <>
      <p className="hint">Reference data from a pinned ATT&amp;CK release. ATT&amp;CK is a MITRE trademark.</p>
      <section aria-labelledby="technique">
        <h2 id="technique">Technique</h2>
        <LookupForm
          key={id ?? ""}
          label="Technique ID"
          initial={id ?? ""}
          hint="For example T1059 or T1059.001."
          onSubmit={(value) => window.location.assign(hrefFor("attack", value))}
        />
        {technique === null ? null : technique.state === "loading" ? (
          <Loading what="technique" />
        ) : technique.state === "error" ? (
          <ErrorNotice error={technique.error} />
        ) : (
          <Fields
            rows={[
              ["ID", <code key="id">{technique.data.id}</code>],
              ["Name", technique.data.name],
              ["Sub-technique of", <Value key="p" value={technique.data.parent_id} empty="Not a sub-technique" />],
              ["Tactics", <List key="t" items={technique.data.tactics} />],
              ["Platforms", <List key="pl" items={technique.data.platforms} />],
              ["Deprecated", technique.data.deprecated ? "Yes" : "No"],
              ["Revoked", technique.data.revoked ? `Yes${technique.data.revoked_by ? `, by ${technique.data.revoked_by}` : ""}` : "No"],
              ["Reference", technique.data.url],
            ]}
          />
        )}
      </section>
      <section aria-labelledby="tactics">
        <h2 id="tactics">Tactics</h2>
        <PagedTable<TacticView>
          what="tactics"
          paged={tactics}
          rowKey={(row) => row.id}
          columns={[
            { header: "Order", cell: (row) => row.order },
            { header: "ID", cell: (row) => <code>{row.id}</code> },
            { header: "Name", cell: (row) => row.name },
            { header: "Short name", cell: (row) => row.shortname },
          ]}
        />
      </section>
    </>
  );
}
