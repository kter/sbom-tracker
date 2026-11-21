import { useRef, useState } from "react";
import { formatFindingAliases } from "./aliases";
import { AnalysisPanel } from "./AnalysisPanel";
import { enumLabel } from "./analysis";
import type { Api, Finding, PortfolioFinding } from "./api";
import { Link, projectHref, vulnerabilityHref } from "./router";
import { ClickableRow, DataTable, DateTime, SeverityBadge } from "./ui";

export function FindingTable({ api, items, showProject = false, loading, error, onSaved }: {
  api: Api;
  items: (Finding | PortfolioFinding)[];
  showProject?: boolean;
  loading: boolean;
  error?: string;
  onSaved: (updated: Finding, previous: Finding) => void;
}) {
  const [selection, setSelection] = useState<{ finding: Finding; trigger: HTMLButtonElement }>();
  const table = useRef<HTMLDivElement>(null);
  const columns = ["Severity", "Vulnerability", "Package", "Fixed in", ...(showProject ? ["Project"] : []), "Analysis state", "Suppressed", "First seen"];

  function dismiss() {
    setSelection(undefined);
    requestAnimationFrame(() => {
      if (selection?.trigger.isConnected) selection.trigger.focus();
      else table.current?.focus();
    });
  }

  return <>
    <DataTable label="Findings" columns={columns} ref={table}>
      {items.map((finding) => (
        <ClickableRow key={JSON.stringify([finding.projectId, finding.findingId])}>
          <td><SeverityBadge severity={finding.severity} cvssScore={finding.cvssScore} /></td>
          <th scope="row">
            <Link href={vulnerabilityHref(finding.vulnId)}>{finding.vulnId}</Link>
            {!!finding.aliases?.length && <small className="muted finding-aliases">{formatFindingAliases(finding.aliases)}</small>}
          </th>
          <td><button type="button" className="row-trigger" data-row-action aria-haspopup="dialog" aria-label={`Analyze ${finding.purl} for ${finding.vulnId}`}
            onClick={(event) => setSelection({ finding, trigger: event.currentTarget })}><code className="purl">{finding.purl}</code></button></td>
          <td>{finding.fixedVersion ?? "—"}</td>
          {showProject && <td><Link href={projectHref(finding.projectId)}>{"projectName" in finding ? finding.projectName : finding.projectId}</Link></td>}
          <td>{enumLabel(finding.analysis.state)}</td>
          <td>{finding.analysis.suppressed ? <span className="badge state-suppressed">Suppressed</span> : "—"}</td>
          <td><DateTime value={finding.firstSeenAt} /></td>
        </ClickableRow>
      ))}
      {!items.length && !loading && !error && <tr><td colSpan={columns.length} className="empty">No findings.</td></tr>}
    </DataTable>
    {selection && <AnalysisPanel key={`${selection.finding.projectId}:${selection.finding.findingId}`} api={api} finding={selection.finding} onDismiss={dismiss} onSaved={onSaved} />}
  </>;
}
