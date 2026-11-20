import { useCallback, useState, type KeyboardEvent } from "react";
import type { Api, EditableFindingState, Finding, FindingFilter, PageOptions } from "../api";
import { errorMessage, usePage, useResource } from "../data";
import { Link, vulnerabilityHref } from "../router";
import { CopyButton, DataTable, DateTime, ErrorMessage, PageControls, SeverityBadge } from "../ui";

function UploadInstructions({ apiUrl, projectId }: { apiUrl: string; projectId: string }) {
  const endpoint = `${apiUrl}/v1/projects/${encodeURIComponent(projectId)}/bom-uploads`;
  const quoted = `'${endpoint.replaceAll("'", "'\\''")}'`;
  const snippet = [
    `UPLOAD=$(curl -fsS -X POST -H "x-api-key: $SBOM_API_KEY" ${quoted}) &&`,
    `URL=$(printf '%s' "$UPLOAD" | jq -r -e '.url') &&`,
    `curl -fsS -X PUT -H 'content-type: application/json' --data-binary @bom.json "$URL"`,
  ].join("\n");

  return (
    <details className="panel upload">
      <summary>Upload from CI</summary>
      <div className="upload-body">
        <p className="muted">Set <code>SBOM_API_KEY</code> as a CI secret and run this command from the directory containing <code>bom.json</code>.</p>
        <pre><code>{snippet}</code></pre>
        <CopyButton value={snippet} label="Copy command" />
      </div>
    </details>
  );
}

const filters = ["open", "suppressed", "resolved", "all"] as const;

function Findings({ api, projectId, filter, changing, setChanging, refreshProject }: {
  api: Api;
  projectId: string;
  filter: FindingFilter;
  changing: string | null;
  setChanging: (id: string | null) => void;
  refreshProject: () => void;
}) {
  const load = useCallback((page: PageOptions, signal: AbortSignal) => (
    api.listFindings(projectId, filter, page, signal)
  ), [api, projectId, filter]);
  const page = usePage(load, "findingId");
  const [mutationError, setMutationError] = useState<string>();

  async function changeState(finding: Finding, state: EditableFindingState) {
    setMutationError(undefined);
    setChanging(finding.findingId);
    try {
      const updated = await api.setFindingState(projectId, finding.findingId, state);
      page.updateItems((items) => items.flatMap((item) => {
        if (item.findingId !== updated.findingId) return [item];
        return filter === "all" || filter === updated.state ? [updated] : [];
      }));
      refreshProject();
    } catch (error) {
      setMutationError(errorMessage(error));
    } finally {
      setChanging(null);
    }
  }

  return (
    <>
      {mutationError && <div className="panel-message"><ErrorMessage message={mutationError} /></div>}
      <DataTable label="Findings" columns={["Severity", "Vulnerability", "Package purl", "Summary", "First seen", "State", "Actions"]}>
        {page.items.map((finding) => (
          <tr key={finding.findingId}>
            <td><SeverityBadge severity={finding.severity} /></td>
            <th scope="row"><Link href={vulnerabilityHref(finding.vulnId)}>{finding.vulnId}</Link></th>
            <td><code className="purl">{finding.purl}</code></td>
            <td className="finding-summary">{finding.summary || "—"}</td>
            <td><DateTime value={finding.firstSeenAt} /></td>
            <td><span className={`badge state-${finding.state}`}>{finding.state}</span></td>
            <td>{finding.state !== "resolved" && (
              <button type="button" disabled={Boolean(changing) || page.loading} onClick={() => void changeState(
                finding, finding.state === "open" ? "suppressed" : "open",
              )}>
                {changing === finding.findingId ? "Saving…" : finding.state === "open" ? "Suppress" : "Reopen"}
              </button>
            )}</td>
          </tr>
        ))}
        {!page.items.length && !page.loading && !page.error && (
          <tr><td colSpan={7} className="empty">{filter === "all" ? "No findings." : `No ${filter} findings.`}</td></tr>
        )}
      </DataTable>
      <PageControls {...page} disabled={Boolean(changing)} />
    </>
  );
}

function Components({ api, projectId }: { api: Api; projectId: string }) {
  const load = useCallback((page: PageOptions, signal: AbortSignal) => (
    api.listComponents(projectId, page, signal)
  ), [api, projectId]);
  const page = usePage(load, "key");
  return (
    <>
      <DataTable label="Components" columns={["Name", "Version", "Package purl", "Licenses"]}>
        {page.items.map((component) => (
          <tr key={component.key}>
            <th scope="row">{component.name}</th>
            <td>{component.version || "—"}</td>
            <td>{component.purl ? <code className="purl">{component.purl}</code> : "—"}</td>
            <td>{component.licenses.join(", ") || "—"}</td>
          </tr>
        ))}
        {!page.items.length && !page.loading && !page.error && <tr><td colSpan={4} className="empty">No components.</td></tr>}
      </DataTable>
      <PageControls {...page} />
    </>
  );
}

const tabs = [{ id: "findings", label: "Findings" }, { id: "components", label: "Components" }] as const;
type Tab = (typeof tabs)[number]["id"];

export function ProjectPage({ api, projectId, apiUrl }: { api: Api; projectId: string; apiUrl: string }) {
  const load = useCallback((signal: AbortSignal) => api.getProject(projectId, signal), [api, projectId]);
  const { data: project, loading, error, refresh } = useResource(load);
  const [tab, setTab] = useState<Tab>("findings");
  const [filter, setFilter] = useState<FindingFilter>("open");
  const [changing, setChanging] = useState<string | null>(null);

  function navigateTabs(event: KeyboardEvent<HTMLDivElement>) {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    if (changing) return;
    const next = event.key === "Home" ? "findings" : event.key === "End" ? "components"
      : tab === "findings" ? "components" : "findings";
    setTab(next);
    event.currentTarget.querySelector<HTMLButtonElement>(`#tab-${next}`)?.focus();
  }

  return (
    <>
      <Link className="back-link" href="/">← Projects</Link>
      <div className="page-heading">
        <h1>{project?.name ?? "Project"}</h1>
        {project?.version && <p className="muted">Version {project.version}</p>}
        {loading && !project && <p className="muted" role="status">Loading project…</p>}
        <ErrorMessage message={error} />
        {error && <button type="button" onClick={refresh}>Retry</button>}
      </div>
      {project && (
        <>
          <dl className="project-stats panel" aria-busy={loading}>
            <div><dt>Last SBOM</dt><dd><DateTime value={project.lastBomAt} /></dd></div>
            <div><dt>Components</dt><dd>{project.componentCount}</dd></div>
            <div><dt>Open findings</dt><dd>{project.openFindingCount}</dd></div>
            <div><dt>Created</dt><dd><DateTime value={project.createdAt} /></dd></div>
          </dl>
          <UploadInstructions apiUrl={apiUrl} projectId={projectId} />
          <section className="panel">
            <div className="tabs-bar">
              <div className="tabs" role="tablist" aria-label="Project details" onKeyDown={navigateTabs}>
                {tabs.map(({ id, label }) => (
                  <button key={id} type="button" role="tab" id={`tab-${id}`} aria-controls="project-panel"
                    aria-selected={tab === id} tabIndex={tab === id ? 0 : -1} disabled={Boolean(changing) && tab !== id}
                    onClick={() => setTab(id)}>{label}</button>
                ))}
              </div>
              {tab === "findings" && (
                <label className="filter-label">State
                  <select value={filter} disabled={Boolean(changing)} onChange={(event) => {
                    const selected = filters.find((state) => state === event.currentTarget.value);
                    if (selected) setFilter(selected);
                  }}>
                    {filters.map((state) => <option key={state} value={state}>{state[0]?.toUpperCase()}{state.slice(1)}</option>)}
                  </select>
                </label>
              )}
            </div>
            <div id="project-panel" role="tabpanel" aria-labelledby={`tab-${tab}`}>
              {tab === "findings"
                ? <Findings key={filter} api={api} projectId={projectId} filter={filter}
                    changing={changing} setChanging={setChanging} refreshProject={refresh} />
                : <Components api={api} projectId={projectId} />}
            </div>
          </section>
        </>
      )}
    </>
  );
}
