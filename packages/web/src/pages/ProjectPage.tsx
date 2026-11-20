import { useCallback, useState, type FormEvent, type KeyboardEvent } from "react";
import type { Api, Finding, FindingFilters, PageOptions, Project } from "../api";
import { ciWorkflow } from "../ci";
import type { Config } from "../config";
import { errorMessage, usePage, useResource } from "../data";
import { FindingFilterControls, DEFAULT_FINDING_FILTERS, matchesFinding } from "../finding-filters";
import { FindingTable } from "../FindingTable";
import { componentHref, Link, navigate } from "../router";
import { CopyButton, DataTable, DateTime, ErrorMessage, PageControls } from "../ui";

function UploadInstructions({ config, projectId }: { config: Config; projectId: string }) {
  const snippet = ciWorkflow(config, projectId);
  return (
    <details className="panel upload">
      <summary>Upload from CI</summary>
      <div className="upload-body">
        <div className="button-row"><span>Project ID <code>{projectId}</code></span>
          <CopyButton value={projectId} label="Copy project ID" />
        </div>
        {snippet ? <>
          <p className="muted">Add this workflow under <code>.github/workflows/</code> in your repository to upload an SBOM using GitHub Actions OIDC.</p>
          <pre><code>{snippet}</code></pre>
          <CopyButton value={snippet} label="Copy workflow" />
        </> : <p className="muted">CI upload is not configured.</p>}
      </div>
    </details>
  );
}

function Findings({ api, projectId, filters, refreshProject }: {
  api: Api;
  projectId: string;
  filters: FindingFilters;
  refreshProject: () => void;
}) {
  const load = useCallback((page: PageOptions, signal: AbortSignal) => (
    api.listFindings(projectId, filters, page, signal)
  ), [api, projectId, filters]);
  const page = usePage(load, "findingId");

  function updateFinding(updated: Finding) {
    page.updateItems((items) => items.map((item) => item.findingId === updated.findingId ? updated : item));
    refreshProject();
  }

  return <>
    <FindingTable api={api} items={page.items.filter((finding) => matchesFinding(finding, filters))}
      loading={page.loading} error={page.error} onSaved={updateFinding} />
    <PageControls {...page} />
  </>;
}

function Components({ api, projectId }: { api: Api; projectId: string }) {
  const load = useCallback((page: PageOptions, signal: AbortSignal) => (
    api.listProjectComponents(projectId, page, signal)
  ), [api, projectId]);
  const page = usePage(load, "key");
  return (
    <>
      <DataTable label="Components" columns={["Name", "Version", "Package purl", "Licenses"]}>
        {page.items.map((component) => (
          <tr key={component.key}>
            <th scope="row">{component.name}</th>
            <td>{component.version || "—"}</td>
            <td>{component.purl ? <Link href={componentHref(component.purl)}><code className="purl">{component.purl}</code></Link> : "—"}</td>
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

export function ProjectPage({ api, projectId, config }: { api: Api; projectId: string; config: Config }) {
  const load = useCallback((signal: AbortSignal) => api.getProject(projectId, signal), [api, projectId]);
  const { data: project, setData, loading, error, refresh } = useResource(load);
  const [tab, setTab] = useState<Tab>("findings");
  const [filters, setFilters] = useState(DEFAULT_FINDING_FILTERS);
  const [editing, setEditing] = useState<Pick<Project, "name" | "version">>();
  const [confirmation, setConfirmation] = useState<string>();
  const [pending, setPending] = useState<"save" | "delete">();
  const [saveError, setSaveError] = useState<string>();
  const [deleteError, setDeleteError] = useState<string>();

  function closeEdit() {
    setEditing(undefined);
    setSaveError(undefined);
  }

  async function saveProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editing || pending) return;
    const fields = new FormData(event.currentTarget);
    const name = String(fields.get("name") ?? "").trim();
    const version = String(fields.get("version") ?? "").trim();
    if (!name) {
      setSaveError("Name is required.");
      return;
    }
    if (name === editing.name && version === editing.version) {
      closeEdit();
      return;
    }

    setPending("save");
    setSaveError(undefined);
    try {
      const updated = await api.updateProject(projectId, {
        name: name === editing.name ? undefined : name,
        version: version === editing.version ? undefined : version,
      });
      setData(updated);
      closeEdit();
      refresh();
    } catch (failure) {
      setSaveError(errorMessage(failure));
    } finally {
      setPending(undefined);
    }
  }

  async function deleteProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!project || confirmation !== project.name || pending) return;
    const pathname = window.location.pathname;
    setPending("delete");
    setDeleteError(undefined);
    try {
      await api.deleteProject(projectId);
      if (window.location.pathname === pathname) navigate("/", { replace: true, scroll: true });
    } catch (failure) {
      setDeleteError(errorMessage(failure));
    } finally {
      setPending(undefined);
    }
  }

  function navigateTabs(event: KeyboardEvent<HTMLDivElement>) {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const next = event.key === "Home" ? "findings" : event.key === "End" ? "components"
      : tab === "findings" ? "components" : "findings";
    setTab(next);
    event.currentTarget.querySelector<HTMLButtonElement>(`#tab-${next}`)?.focus();
  }

  return (
    <>
      <Link className="back-link" href="/">← Projects</Link>
      <div className="page-heading">
        {editing ? <>
          <h1>Edit project</h1>
          <form className="project-edit" onSubmit={(event) => void saveProject(event)}>
            <label>Name<input name="name" required defaultValue={editing.name} disabled={!!pending} autoFocus /></label>
            <label>Version<input name="version" defaultValue={editing.version} disabled={!!pending} /></label>
            <ErrorMessage message={saveError} />
            <div className="button-row">
              <button className="primary" type="submit" disabled={!!pending}>{pending === "save" ? "Saving…" : "Save"}</button>
              <button type="button" disabled={!!pending} onClick={closeEdit}>Cancel</button>
            </div>
          </form>
        </> : <>
          <div className="heading-line">
            <h1>{project?.name ?? "Project"}</h1>
            {project && <button type="button" disabled={!!pending} onClick={() => setEditing(project)}>Edit</button>}
          </div>
          {project?.version && <p className="muted">Version {project.version}</p>}
        </>}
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
          <UploadInstructions config={config} projectId={projectId} />
          <section className="panel">
            <div className="tabs-bar">
              <div className="tabs" role="tablist" aria-label="Project details" onKeyDown={navigateTabs}>
                {tabs.map(({ id, label }) => (
                  <button key={id} type="button" role="tab" id={`tab-${id}`} aria-controls="project-panel"
                    aria-selected={tab === id} tabIndex={tab === id ? 0 : -1} onClick={() => setTab(id)}>{label}</button>
                ))}
              </div>
              {tab === "findings" && <div className="filter-bar">
                <FindingFilterControls filters={filters} onChange={(changes) => setFilters((current) => ({ ...current, ...changes }))} />
              </div>}
            </div>
            <div id="project-panel" role="tabpanel" aria-labelledby={`tab-${tab}`}>
              {tab === "findings"
                ? <Findings key={`${filters.state}-${filters.suppressed}`} api={api} projectId={projectId} filters={filters} refreshProject={refresh} />
                : <Components api={api} projectId={projectId} />}
            </div>
          </section>
          <section className="panel form-panel project-danger" aria-labelledby="delete-project-title">
            <h2 id="delete-project-title">Danger zone</h2>
            {confirmation === undefined
              ? <button className="danger" type="button" disabled={!!pending} onClick={() => setConfirmation("")}>Delete project</button>
              : <form onSubmit={(event) => void deleteProject(event)}>
                <p>Deleting this project removes its components, findings, and audit history.</p>
                <label>Type <strong>{project.name}</strong> to confirm
                  <input value={confirmation} onChange={(event) => setConfirmation(event.currentTarget.value)}
                    disabled={!!pending} autoComplete="off" autoFocus />
                </label>
                <ErrorMessage message={deleteError} />
                <div className="button-row">
                  <button className="danger" type="submit" disabled={!!pending || confirmation !== project.name}>
                    {pending === "delete" ? "Deleting…" : "Delete"}
                  </button>
                  <button type="button" disabled={!!pending} onClick={() => {
                    setConfirmation(undefined);
                    setDeleteError(undefined);
                  }}>Cancel</button>
                </div>
              </form>}
          </section>
        </>
      )}
    </>
  );
}
