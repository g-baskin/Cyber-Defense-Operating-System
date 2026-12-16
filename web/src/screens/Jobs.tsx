import { ErrorNotice, Fields, List, Loading, LookupForm, useClient, useLookup, useResource, Value } from "../components/common";
import { hrefFor } from "../routes";

export function JobsScreen({ id }: { id: string | null }) {
  const client = useClient();
  const lookup = useLookup("jobs", id);
  const resource = useResource(id === null ? null : `job:${id}:${lookup.attempt}`, () => client.job(id ?? ""));
  return (
    <>
      <LookupForm
        key={id ?? ""}
        label="Job ID"
        initial={id ?? ""}
        hint="Jobs are opened by their identifier."
        onSubmit={lookup.submit}
      />
      {resource === null ? null : resource.state === "loading" ? (
        <Loading what="job" />
      ) : resource.state === "error" ? (
        <ErrorNotice error={resource.error} />
      ) : (
        <>
          <h2>Job summary</h2>
          <Fields
            rows={[
              ["Job ID", <code key="id">{resource.data.job_id}</code>],
              ["Type", resource.data.job_type],
              ["Status", resource.data.status],
              ["Attempts", `${resource.data.attempt_count} of ${resource.data.max_attempts}`],
              ["Error code", <Value key="e" value={resource.data.error_code} empty="None" />],
              ["Created", resource.data.created_at],
              ["Updated", resource.data.updated_at],
              ["Deadline", resource.data.deadline_at],
            ]}
          />
          <h3>Result</h3>
          {resource.data.result_summary === null ? (
            <p className="muted">No result recorded.</p>
          ) : (
            <>
              <Fields
                rows={[
                  ["State", resource.data.result_summary.state],
                  ["Returned records", resource.data.result_summary.returned_count],
                  ["Matched records", <Value key="m" value={resource.data.result_summary.matched_count} empty="Unknown" />],
                  ["Partial reasons", <List key="p" items={resource.data.result_summary.partial_reasons} />],
                  ["Warnings", <List key="w" items={resource.data.result_summary.warnings} />],
                  ["Reason", <Value key="r" value={resource.data.result_summary.reason} empty="None" />],
                  ["Event time range", `${resource.data.result_summary.earliest_event_at ?? "not recorded"} to ${resource.data.result_summary.latest_event_at ?? "not recorded"}`],
                ]}
              />
              {!resource.data.result_summary.supports_no_matches && (
                <p className="note">This result cannot establish that no matching events exist. A zero count here is not verified absence.</p>
              )}
            </>
          )}
          <p>
            <a href={hrefFor("evidence")}>Open evidence by ID</a>
          </p>
        </>
      )}
    </>
  );
}
