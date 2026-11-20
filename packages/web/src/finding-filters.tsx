import { ANALYSIS_STATES } from "../../core/src/analysis";
import { SEVERITY_LEVELS } from "../../core/src/severity";
import { enumLabel } from "./analysis";
import type { Finding, FindingFilters, PortfolioFindingOptions, Severity } from "./api";
import { FilterSelect } from "./ui";

export const findingStates = ["open", "resolved", "all"] as const;
export const suppressionValues = ["false", "all", "true"] as const;
export const DEFAULT_FINDING_FILTERS: FindingFilters = { state: "open", suppressed: "false" };

export function matchesFinding(finding: Finding, { state, suppressed, analysisState }:
  Partial<Pick<PortfolioFindingOptions, "state" | "suppressed" | "analysisState">>) {
  return (!state || state === "all" || finding.state === state) &&
    (!suppressed || suppressed === "all" || finding.analysis.suppressed === (suppressed === "true")) &&
    (!analysisState || finding.analysis.state === analysisState);
}

export function FindingFilterControls({ filters, onChange }: {
  filters: FindingFilters;
  onChange: (changes: Partial<FindingFilters>) => void;
}) {
  return <>
    <FilterSelect label="State" value={filters.state} options={findingStates.map((state) => [state, enumLabel(state)])}
      onChange={(state) => onChange({ state })} />
    <FilterSelect label="Suppressed" value={filters.suppressed} options={[["false", "Hide"], ["all", "Show"], ["true", "Only"]]}
      onChange={(suppressed) => onChange({ suppressed })} />
  </>;
}

export function SeverityFilter({ value, onChange }: { value?: Severity; onChange: (value?: Severity) => void }) {
  return <FilterSelect label="Severity" value={value ?? ""}
    options={[["", "All severities"], ...SEVERITY_LEVELS.map((severity) => [severity, enumLabel(severity)] as const)]}
    onChange={(severity) => onChange(severity || undefined)} />;
}

export const analysisStateOptions = ANALYSIS_STATES.map((state) => [state, enumLabel(state)] as const);
