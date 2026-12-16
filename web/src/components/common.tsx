import { createContext, useContext, useEffect, useId, useState, type ReactNode } from "react";
import { ApiError, type ApiClient, type Query } from "../api/client";
import type { Page } from "../api/types";
import { hrefFor, type SectionId } from "../routes";

export const ClientContext = createContext<ApiClient | null>(null);

export function useClient(): ApiClient {
  const client = useContext(ClientContext);
  if (client === null) throw new Error("ApiClient not provided");
  return client;
}

export type Resource<T> =
  | { state: "loading" }
  | { state: "error"; error: ApiError }
  | { state: "ready"; data: T };

function asApiError(caught: unknown): ApiError {
  return caught instanceof ApiError ? caught : new ApiError("unknown_error", null);
}

/** Loads once per key. `load` must be stable for a given key. */
export function useResource<T>(key: string | null, load: () => Promise<T>): Resource<T> | null {
  const [resource, setResource] = useState<{ key: string; value: Resource<T> } | null>(null);
  useEffect(() => {
    if (key === null) return;
    let active = true;
    setResource({ key, value: { state: "loading" } });
    load().then(
      (data) => active && setResource({ key, value: { state: "ready", data } }),
      (caught: unknown) => active && setResource({ key, value: { state: "error", error: asApiError(caught) } }),
    );
    return () => {
      active = false;
    };
  }, [key]);
  if (key === null) return null;
  return resource?.key === key ? resource.value : { state: "loading" };
}

/** Cursor paging over a list endpoint. Resets to the first page when filters change. */
export function usePaged<T>(name: string, filters: Query, load: (query: Query) => Promise<Page<T>>) {
  const filterKey = JSON.stringify(filters);
  const [stack, setStack] = useState<{ filterKey: string; cursors: string[] }>({ filterKey, cursors: [] });
  let cursors = stack.cursors;
  if (stack.filterKey !== filterKey) {
    // A filter change discards the stored page position, so restoring an earlier filter
    // starts again at page 1 rather than reviving a stale cursor.
    cursors = [];
    setStack({ filterKey, cursors });
  }
  const cursor = cursors[cursors.length - 1];
  const resource = useResource(`${name}:${filterKey}:${cursor ?? ""}`, () =>
    load(cursor === undefined ? filters : { ...filters, cursor }),
  );
  return {
    resource,
    pageNumber: cursors.length + 1,
    next: (nextCursor: string) => setStack({ filterKey, cursors: [...cursors, nextCursor] }),
    previous: () => setStack({ filterKey, cursors: cursors.slice(0, -1) }),
  };
}

/**
 * Lookup by identifier. Submitting a different ID navigates; re-submitting the current ID bumps
 * `attempt`, which callers include in their resource key so the same ID is fetched again.
 */
export function useLookup(section: SectionId, id: string | null) {
  const [attempt, setAttempt] = useState(0);
  const submit = (value: string) => {
    if (value === id) setAttempt((current) => current + 1);
    else window.location.assign(hrefFor(section, value));
  };
  return { attempt, submit };
}

export function Loading({ what }: { what: string }) {
  return (
    <p role="status" className="state loading">
      Loading {what}…
    </p>
  );
}

/** Error display. 403 is withheld, 404 is not found; neither reveals whether data exists elsewhere. */
export function ErrorNotice({ error }: { error: ApiError }) {
  if (error.code === "authorization_denied") {
    return (
      <div role="alert" className="state withheld">
        <p>
          <strong>Withheld.</strong> Your role is not authorized for this view, so nothing about it is shown.
        </p>
        <ErrorDetail error={error} />
      </div>
    );
  }
  if (error.code === "not_found") {
    return (
      <div role="alert" className="state notfound">
        <p>
          <strong>Not found.</strong> Nothing with this identifier is visible to you.
        </p>
        <ErrorDetail error={error} />
      </div>
    );
  }
  return (
    <div role="alert" className="state error">
      <p>{error.message}</p>
      <ErrorDetail error={error} />
    </div>
  );
}

function ErrorDetail({ error }: { error: ApiError }) {
  return (
    <p className="detail">
      Code <code>{error.code}</code>
      {error.status !== null && <> · HTTP {error.status}</>}
      {error.requestId && (
        <>
          {" "}
          · request <code>{error.requestId}</code>
        </>
      )}
    </p>
  );
}

export function Empty({ what }: { what: string }) {
  return (
    <p role="status" className="state empty">
      No {what} returned. This covers only what your role and tenant can see; it is not proof that none exist.
    </p>
  );
}

export function NotYetAvailable() {
  return (
    <div role="status" className="state reserved">
      <p>
        <strong>Not yet available.</strong> This view's API endpoint is reserved and not served in this release.
      </p>
      <p>No data is shown. That is not the same as there being nothing to show.</p>
    </div>
  );
}

/** Renders an untrusted value as text. Null is "not recorded"; "unknown" is marked unverified. */
export function Value({ value, empty = "Not recorded" }: { value: string | number | boolean | null; empty?: string }) {
  if (value === null || value === "") return <span className="muted">{empty}</span>;
  if (typeof value === "boolean") return <>{value ? "Yes" : "No"}</>;
  if (value === "unknown") return <span className="unknown">Unknown (not determined)</span>;
  return <>{String(value)}</>;
}

export function List({ items, empty = "None" }: { items: readonly string[]; empty?: string }) {
  if (items.length === 0) return <span className="muted">{empty}</span>;
  return <>{items.join(", ")}</>;
}

export interface Column<T> {
  header: string;
  cell: (row: T) => ReactNode;
}

export function Table<T>({ caption, columns, rows, rowKey }: { caption: string; columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string }) {
  return (
    <div className="table-wrap">
      <table>
        <caption>{caption}</caption>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.header} scope="col">
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={rowKey(row)}>
              {columns.map((column) => (
                <td key={column.header}>{column.cell(row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Fields({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="fields">
      {rows.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function FilterSelect({ label, value, options, onChange }: { label: string; value: string; options: readonly string[]; onChange: (value: string) => void }) {
  const id = useId();
  return (
    <div className="filter">
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(event) => onChange(event.target.value)}>
        <option value="">Any</option>
        {options.map((option) => (
          <option key={option} value={option}>
            {option}
          </option>
        ))}
      </select>
    </div>
  );
}

/** Renders a paged list with loading, error, empty and paging controls. */
export function PagedTable<T>({ what, paged, columns, rowKey }: {
  what: string;
  paged: ReturnType<typeof usePaged<T>>;
  columns: Column<T>[];
  rowKey: (row: T) => string;
}) {
  const { resource, pageNumber, next, previous } = paged;
  if (resource === null || resource.state === "loading") return <Loading what={what} />;
  if (resource.state === "error") return <ErrorNotice error={resource.error} />;
  const { items, next_cursor } = resource.data;
  return (
    <>
      {items.length === 0 ? (
        <Empty what={what} />
      ) : (
        <Table caption={`${what}, page ${pageNumber}`} columns={columns} rows={items} rowKey={rowKey} />
      )}
      <div className="pager">
        <button type="button" className="button secondary" onClick={previous} disabled={pageNumber === 1}>
          Previous page
        </button>
        <button
          type="button"
          className="button secondary"
          onClick={() => next_cursor !== null && next(next_cursor)}
          disabled={next_cursor === null}
        >
          Next page
        </button>
      </div>
    </>
  );
}

/** Identifier lookup form for endpoints that have no list (evidence, jobs, techniques). */
export function LookupForm({ label, initial, onSubmit, hint }: { label: string; initial: string; onSubmit: (id: string) => void; hint: string }) {
  const [value, setValue] = useState(initial);
  const id = useId();
  const hintId = useId();
  return (
    <form
      className="lookup"
      onSubmit={(event) => {
        event.preventDefault();
        if (value.trim() !== "") onSubmit(value.trim());
      }}
    >
      <label htmlFor={id}>{label}</label>
      <p id={hintId} className="hint">
        {hint}
      </p>
      <div className="lookup-row">
        <input id={id} value={value} onChange={(event) => setValue(event.target.value)} aria-describedby={hintId} spellCheck={false} autoComplete="off" />
        <button type="submit" className="button">
          Look up
        </button>
      </div>
    </form>
  );
}
