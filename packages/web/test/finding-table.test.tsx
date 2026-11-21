import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { DEFAULT_ANALYSIS } from "../../core/src/analysis";
import { AnalysisPanel } from "../src/AnalysisPanel";
import { createApiClient, type Finding, type PortfolioFinding } from "../src/api";
import { FindingTable } from "../src/FindingTable";

const api = createApiClient("https://api.example.test", () => undefined, () => {});
const timestamp = "2026-11-19T00:00:00.000Z";
const finding: Finding = {
  findingId: "f1", projectId: "p1", vulnId: "OSV-1", purl: "pkg:npm/minimist@1.2.0", aliases: [],
  severity: "HIGH", state: "open", analysis: DEFAULT_ANALYSIS, firstSeenAt: timestamp, updatedAt: timestamp,
};
const fixed: PortfolioFinding = { ...finding, projectName: "Example", projectVersion: "1", fixedVersion: "1.2.6" };

describe("fixed version display", () => {
  it.each([false, true])("renders the Fixed in column with showProject=%s", (showProject) => {
    const markup = renderToStaticMarkup(<FindingTable api={api} items={[fixed, { ...finding, findingId: "f2" }]}
      loading={false} onSaved={() => {}} showProject={showProject} />);
    expect(markup).toContain('<th scope="col">Fixed in</th>');
    expect(markup).toContain("</button></td><td>1.2.6</td>");
    expect(markup).toContain("</button></td><td>—</td>");
  });

  it("shows the fixed version in the analysis header when available", () => {
    const render = (item: Finding) =>
      renderToStaticMarkup(<AnalysisPanel api={api} finding={item} onSaved={() => {}} onDismiss={() => {}} />);
    expect(render(fixed)).toContain("<span>Fixed in 1.2.6</span>");
    expect(render(finding)).not.toContain("Fixed in");
  });
});
