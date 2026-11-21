import { useCallback } from "react";
import type { Api, PageOptions } from "../api";
import { usePage, useResource } from "../data";
import { readQuery } from "../query";
import { componentHref, Link, projectHref, updateRouteQuery, vulnerabilityHref } from "../router";
import { ClickableRow, DataTable, DateTime, ErrorMessage, PageControls, QuerySearch, SeverityBadge } from "../ui";

function ComponentList({ api, q }: { api: Api; q: string }) {
  const load = useCallback((page: PageOptions, signal: AbortSignal) => api.listComponents({ ...page, q: q || undefined }, signal), [api, q]);
  const page = usePage(load, "purl");
  return <>
    <DataTable label="Components" columns={["Package purl", "Type", "Namespace", "Name", "Version", "Last checked"]}>
      {page.items.map((component) => (
        <ClickableRow key={component.purl}>
          <th scope="row"><Link href={componentHref(component.purl)} data-row-action><code className="purl">{component.purl}</code></Link></th>
          <td>{component.type}</td>
          <td>{component.namespace || "—"}</td>
          <td>{component.name}</td>
          <td>{component.version || "—"}</td>
          <td><DateTime value={component.lastCheckedAt} /></td>
        </ClickableRow>
      ))}
      {!page.loading && !page.error && !page.items.length && <tr><td colSpan={6} className="empty">No components.</td></tr>}
    </DataTable>
    <PageControls {...page} />
  </>;
}

const setSearch = (q: string) => updateRouteQuery({ q: q || undefined });

export function ComponentsPage({ api, path }: { api: Api; path: string }) {
  const q = readQuery(path).get("q") ?? "";
  return <>
    <div className="page-heading"><h1>Components</h1></div>
    <section className="panel">
      <div className="panel-header filter-bar"><QuerySearch label="Search components" value={q} onChange={setSearch} /></div>
      <ComponentList key={q} api={api} q={q} />
    </section>
  </>;
}

export function ComponentPage({ api, purl }: { api: Api; purl: string }) {
  const load = useCallback((signal: AbortSignal) => api.getComponent(purl, signal), [api, purl]);
  const { data: component, loading, error, refresh } = useResource(load);
  return <>
    <Link className="back-link" href="/components">← Components</Link>
    <div className="page-heading">
      <h1>{component?.name ?? "Component"}</h1>
      {(component?.purl || purl) && <code className="purl">{component?.purl ?? purl}</code>}
      {loading && <p className="muted" role="status">Loading component…</p>}
      <ErrorMessage message={error} />
      {error && <button type="button" onClick={refresh}>Retry</button>}
    </div>
    {component && <>
      <dl className="project-stats panel">
        <div><dt>Type</dt><dd>{component.type}</dd></div>
        <div><dt>Namespace</dt><dd>{component.namespace || "—"}</dd></div>
        <div><dt>Name</dt><dd>{component.name}</dd></div>
        <div><dt>Version</dt><dd>{component.version || "—"}</dd></div>
      </dl>
      <div className="split-layout">
        <section className="panel detail-panel">
          <h2>Vulnerabilities</h2>
          {component.vulnerabilities.length ? <ul className="plain-list">
            {component.vulnerabilities.map((vulnerability) => <li key={vulnerability.id}>
              <div className="heading-line">
                <Link href={vulnerabilityHref(vulnerability.id)}>{vulnerability.id}</Link>
                <SeverityBadge severity={vulnerability.severity} />
                {vulnerability.fixedVersion && <span>Fixed in {vulnerability.fixedVersion}</span>}
              </div>
              {vulnerability.summary && <p className="muted">{vulnerability.summary}</p>}
            </li>)}
          </ul> : <p className="muted">No vulnerabilities.</p>}
        </section>
        <section className="panel detail-panel">
          <h2>Projects using this component</h2>
          {component.projects.length ? <ul className="plain-list">
            {component.projects.map((project) => <li key={project.id}>
              <Link href={projectHref(project.id)}>{project.name}{project.version && ` (${project.version})`}</Link>
            </li>)}
          </ul> : <p className="muted">No projects use this component.</p>}
        </section>
      </div>
    </>}
  </>;
}
