import { useCallback, useMemo } from "react";
import { ANALYSIS_STATES } from "../../../core/src/analysis";
import { SEVERITY_LEVELS } from "../../../core/src/severity";
import { formatFindingAliases } from "../aliases";
import type { Api, Finding, FindingGroup, PortfolioFindingOptions } from "../api";
import { useResource } from "../data";
import { analysisStateOptions, DEFAULT_FINDING_FILTERS, FindingFilterControls, findingStates, matchesFinding, SeverityFilter, suppressionValues } from "../finding-filters";
import { FindingTable } from "../FindingTable";
import { queryChoice, readQuery } from "../query";
import { Link, updateRouteQuery, vulnerabilityHref } from "../router";
import { ClickableRow, DataTable, ErrorMessage, FilterSelect, QuerySearch, SeverityBadge } from "../ui";

const pageSize = 50;
const setSearch = (q: string) => updateRouteQuery({ q: q || undefined, offset: undefined });

function GroupTable({ items, loading, error }: { items: FindingGroup[]; loading: boolean; error?: string }) {
  return <DataTable label="Findings grouped by vulnerability" columns={["Severity", "Vulnerability", "Summary", "Findings", "Projects", "Suppressed"]}>
    {items.map((group) => (
      <ClickableRow key={group.vulnId}>
        <td><SeverityBadge severity={group.severity} cvssScore={group.cvssScore} /></td>
        <th scope="row">
          <Link href={vulnerabilityHref(group.vulnId)} data-row-action>{group.vulnId}</Link>
          {!!group.aliases?.length && <small className="muted finding-aliases">{formatFindingAliases(group.aliases)}</small>}
        </th>
        <td className="finding-summary">{group.summary || "—"}</td>
        <td className="numeric">{group.findingCount}</td>
        <td className="numeric">{group.projectCount}</td>
        <td className="numeric">{group.suppressedCount}</td>
      </ClickableRow>
    ))}
    {!items.length && !loading && !error && <tr><td colSpan={6} className="empty">No matching vulnerabilities.</td></tr>}
  </DataTable>;
}

function AuditResults({ api, options, grouped }: { api: Api; options: PortfolioFindingOptions; grouped: boolean }) {
  const load = useCallback(async (signal: AbortSignal) => grouped
    ? { grouped: true as const, page: await api.listPortfolioFindings({ ...options, groupBy: "vulnerability" }, signal) }
    : { grouped: false as const, page: await api.listPortfolioFindings(options, signal) }, [api, grouped, options]);
  const { data, setData, loading, error, refresh } = useResource(load);
  const { offset, limit } = options;
  const { items, total } = data?.page ?? { items: [], total: 0 };

  function updateFinding(updated: Finding, previous: Finding) {
    const matches = matchesFinding(updated, options);
    const isUpdatedFinding = (finding: Finding) => finding.projectId === updated.projectId && finding.findingId === updated.findingId;
    const wasListed = !data?.grouped && (data?.page.items.some(isUpdatedFinding) ?? false);
    setData((current) => {
      if (!current || current.grouped) return current;
      return {
        grouped: false,
        page: {
          items: current.page.items.flatMap((finding) => {
            if (!isUpdatedFinding(finding)) return [finding];
            return matches ? [{ ...finding, ...updated }] : [];
          }),
          total: current.page.total,
        },
      };
    });
    if ((!matches && wasListed) || matches !== matchesFinding(previous, options)) refresh();
  }

  return <>
    {grouped
      ? <GroupTable items={data?.grouped ? data.page.items : []} loading={loading} error={error} />
      : <FindingTable api={api} items={data && !data.grouped ? data.page.items : []} showProject
        loading={loading} error={error} onSaved={updateFinding} />}
    <div className="panel-footer">
      <ErrorMessage message={error} />
      {error && <button type="button" onClick={refresh}>Retry</button>}
      {loading && <p className="muted" role="status">Loading…</p>}
      {(data || offset > 0) && <div className="button-row audit-paging" aria-label="Results pagination" role="group">
        <p className="muted numeric" role="status">
          {data ? (items.length ? `${offset + 1}–${offset + items.length} of ${total}` : `0 of ${total}`) : null}
        </p>
        <button type="button" disabled={offset === 0 || loading} onClick={() => updateRouteQuery({ offset: Math.max(0, offset - limit) || undefined })}>Previous</button>
        <button type="button" disabled={offset + limit >= total || loading} onClick={() => updateRouteQuery({ offset: offset + limit })}>Next</button>
      </div>}
    </div>
  </>;
}

export function AuditPage({ api, path }: { api: Api; path: string }) {
  const query = readQuery(path);
  const q = query.get("q") ?? "";
  const state = queryChoice(query, "state", findingStates) ?? DEFAULT_FINDING_FILTERS.state;
  const suppressed = queryChoice(query, "suppressed", suppressionValues) ?? DEFAULT_FINDING_FILTERS.suppressed;
  const severity = queryChoice(query, "severity", SEVERITY_LEVELS);
  const analysisState = queryChoice(query, "analysisState", ANALYSIS_STATES);
  const grouped = query.get("groupBy") === "vulnerability";
  const rawOffset = query.get("offset") ?? "0";
  const offset = /^\d+$/.test(rawOffset) && Number.isSafeInteger(Number(rawOffset)) ? Number(rawOffset) : 0;
  const options = useMemo(() => ({ state, suppressed, severity, analysisState, q: q || undefined, offset, limit: pageSize }),
    [state, suppressed, severity, analysisState, q, offset]);

  return <>
    <div className="page-heading"><h1>Vulnerability Audit</h1></div>
    <section className="panel">
      <div className="panel-header audit-toolbar">
        <div className="button-row" role="group" aria-label="Audit view">
          <button type="button" aria-pressed={!grouped} onClick={() => {
            if (grouped) updateRouteQuery({ groupBy: undefined, offset: undefined });
          }}>Findings</button>
          <button type="button" aria-pressed={grouped} onClick={() => {
            if (!grouped) updateRouteQuery({ groupBy: "vulnerability", offset: undefined });
          }}>Grouped by vulnerability</button>
        </div>
        <div className="filter-bar">
          <QuerySearch label="Search findings" value={q} onChange={setSearch} />
          <FindingFilterControls filters={{ state, suppressed }} onChange={(changes) => updateRouteQuery({ ...changes, offset: undefined })} />
          <SeverityFilter value={severity} onChange={(value) => updateRouteQuery({ severity: value, offset: undefined })} />
          <FilterSelect label="Analysis state" value={analysisState ?? ""} options={[["", "All analysis states"], ...analysisStateOptions]}
            onChange={(value) => updateRouteQuery({ analysisState: value || undefined, offset: undefined })} />
        </div>
      </div>
      <AuditResults key={JSON.stringify([grouped, options])} api={api} options={options} grouped={grouped} />
    </section>
  </>;
}
