import { useCallback } from "react";
import { SEVERITY_LEVELS } from "../../../core/src/severity";
import type { Api, PageOptions, Severity } from "../api";
import { cvssScoreVersion } from "../cvss";
import { usePage } from "../data";
import { SeverityFilter } from "../finding-filters";
import { queryChoice, readQuery } from "../query";
import { Link, updateRouteQuery, vulnerabilityHref } from "../router";
import { DataTable, DateTime, PageControls, QuerySearch, SeverityBadge } from "../ui";

function VulnerabilityList({ api, q, severity }: { api: Api; q: string; severity?: Severity }) {
  const load = useCallback((page: PageOptions, signal: AbortSignal) => (
    api.listVulnerabilities({ ...page, q: q || undefined, severity }, signal)
  ), [api, q, severity]);
  const page = usePage(load, "id");

  return <>
    <DataTable label="Vulnerabilities" columns={["ID", "Severity", "Published", "Summary", "Affected projects"]}>
      {page.items.map((vulnerability) => {
        const scoreVersion = cvssScoreVersion(vulnerability);
        return (
          <tr key={vulnerability.id}>
            <th scope="row"><Link href={vulnerabilityHref(vulnerability.id)}>{vulnerability.id}</Link></th>
            <td>
              <SeverityBadge severity={vulnerability.severity} cvssScore={vulnerability.cvssScore} />
              {scoreVersion && <> <small className="muted">{scoreVersion}</small></>}
            </td>
            <td><DateTime value={vulnerability.published} /></td>
            <td className="finding-summary">{vulnerability.summary || "—"}</td>
            <td className="numeric">{vulnerability.affectedProjectCount}</td>
          </tr>
        );
      })}
      {!page.items.length && !page.loading && !page.error && <tr><td colSpan={5} className="empty">No vulnerabilities.</td></tr>}
    </DataTable>
    <PageControls {...page} />
  </>;
}

const setSearch = (q: string) => updateRouteQuery({ q: q || undefined });

export function VulnerabilitiesPage({ api, path }: { api: Api; path: string }) {
  const query = readQuery(path);
  const q = query.get("q") ?? "";
  const severity = queryChoice(query, "severity", SEVERITY_LEVELS);

  return <>
    <div className="page-heading"><h1>Vulnerabilities</h1></div>
    <section className="panel">
      <div className="panel-header filter-bar">
        <QuerySearch label="Search vulnerabilities" value={q} onChange={setSearch} />
        <SeverityFilter value={severity} onChange={(value) => updateRouteQuery({ severity: value })} />
      </div>
      <VulnerabilityList key={JSON.stringify([q, severity])} api={api} q={q} severity={severity} />
    </section>
  </>;
}
