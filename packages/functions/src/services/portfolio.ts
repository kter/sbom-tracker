import { normalizePurl, purlParts, SEVERITY_LEVELS } from "@sbom-tracker/core";
import type { AnalysisState, SeverityLevel } from "@sbom-tracker/core";
import { BadRequest, NotFound } from "../errors.js";
import { allItems } from "../repository.js";
import type { Finding, FindingState, Page, PageOptions, SuppressionFilter, TrackerRepository } from "../repository.js";
import { publicFinding, publicVulnerability } from "./projects.js";

interface SearchPage {
  q?: string;
  limit: number;
  nextToken?: string;
}

interface PortfolioFindingsOptions {
  state?: FindingState | "all";
  suppressed?: SuppressionFilter;
  severity?: SeverityLevel;
  analysisState?: AnalysisState;
  q?: string;
  groupBy?: "vulnerability";
  limit: number;
  offset: number;
}

interface RankedFinding {
  severity: SeverityLevel;
  cvssScore?: number;
}

interface FindingGroup extends RankedFinding {
  vulnId: string;
  aliases: string[];
  summary?: string;
  findingCount: number;
  projectCount: number;
  suppressedCount: number;
}

function matches(query: string, ...fields: (string | undefined)[]): boolean {
  return !query || fields.some((field) => field?.toLowerCase().includes(query));
}

async function searchPage<T, R>(
  fetchPage: (options: PageOptions) => Promise<Page<T>>,
  select: (item: T) => R | undefined,
  { limit, nextToken }: SearchPage,
): Promise<Page<R>> {
  const items: R[] = [];
  do {
    const page = await fetchPage({ limit: limit - items.length, nextToken });
    for (const item of page.items) {
      const selected = select(item);
      if (selected !== undefined) items.push(selected);
    }
    nextToken = page.nextToken;
  } while (nextToken && items.length < limit);
  return nextToken ? { items, nextToken } : { items };
}

async function mapInBatches<T, R>(items: T[], size: number, map: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = [];
  for (let offset = 0; offset < items.length; offset += size) {
    results.push(...await Promise.all(items.slice(offset, offset + size).map(map)));
  }
  return results;
}

function compareRank(a: RankedFinding, b: RankedFinding): number {
  return SEVERITY_LEVELS.indexOf(a.severity) - SEVERITY_LEVELS.indexOf(b.severity) ||
    (b.cvssScore ?? -1) - (a.cvssScore ?? -1);
}

export function createPortfolioService(repository: TrackerRepository) {
  return {
    listComponents(options: SearchPage) {
      const query = options.q?.toLowerCase() ?? "";
      return searchPage((page) => repository.listPackages(undefined, page), (item) => {
        if (!matches(query, item.purl)) return undefined;
        const parts = purlParts(item.purl);
        return parts ? { ...item, ...parts } : undefined;
      }, options);
    },
    async getComponent(value: string) {
      const purl = normalizePurl(value);
      const parts = purl && purlParts(purl);
      if (!purl || !parts || Buffer.byteLength(`PURL#${purl}`) > 2048) throw new BadRequest("Invalid purl");
      if (!await repository.getPackage(purl)) throw new NotFound("Component not found");
      const projectIds = await repository.projectsForPurl(purl);
      const projects = [];
      const findings = new Map<string, Finding>();
      for (const id of projectIds) {
        const project = await repository.getProject(id);
        if (!project) continue;
        projects.push({ id, name: project.name, version: project.version });
        for (const finding of await repository.findingsForPurl(id, purl)) {
          const current = findings.get(finding.vulnId);
          if (!current || (finding.state === "open" && current.state === "resolved") ||
              (finding.state === current.state && !current.fixedVersion && finding.fixedVersion)) {
            findings.set(finding.vulnId, finding);
          }
        }
      }
      const vulnerabilities = await mapInBatches([...findings.values()], 10, async ({ vulnId: id, fixedVersion }) => {
        const vulnerability = await repository.getVulnerability(id);
        return { id, severity: vulnerability?.severity ?? "UNKNOWN", summary: vulnerability?.summary, fixedVersion };
      });
      return { purl, ...parts, projects, vulnerabilities };
    },
    async listVulnerabilities(options: SearchPage & { severity?: SeverityLevel }) {
      const query = options.q?.toLowerCase() ?? "";
      const page = await searchPage((page) => repository.listVulnerabilities(page), (item) =>
        (!options.severity || item.severity === options.severity) &&
          matches(query, item.id, item.summary, ...item.aliases, ...(item.groupedAliases ?? []))
          ? item : undefined, options);
      const items = await mapInBatches(page.items, 10, async (item) => ({
        ...publicVulnerability(item), affectedProjectCount: (await repository.projectsForVulnerability(item.id)).length,
      }));
      return { ...page, items };
    },
    async listPortfolioFindings({
      state = "open", suppressed = "false", severity, analysisState, q, groupBy, limit, offset,
    }: PortfolioFindingsOptions) {
      const query = q?.toLowerCase() ?? "";
      const projects = [];
      for await (const project of allItems((page) => repository.listProjects(page))) projects.push(project);
      const byProject = await mapInBatches(projects, 5, async ({ id, name, version }) => {
        const items = [];
        for await (const finding of allItems((page) => repository.listFindings(id, state, page, suppressed))) {
          if (severity && finding.severity !== severity) continue;
          if (analysisState && finding.analysis.state !== analysisState) continue;
          if (!matches(query, finding.vulnId, finding.purl, finding.summary, name, ...finding.aliases)) continue;
          items.push({ ...publicFinding(finding), projectName: name, projectVersion: version });
        }
        return items;
      });
      const findings = byProject.flat().sort((a, b) => compareRank(a, b) || b.firstSeenAt.localeCompare(a.firstSeenAt));
      if (!groupBy) return { items: findings.slice(offset, offset + limit), total: findings.length };

      const byVulnerability = new Map<string, {
        group: Omit<FindingGroup, "aliases">; projects: Set<string>; aliases: Set<string>;
      }>();
      for (const { vulnId, severity, cvssScore, summary, projectId, analysis, aliases } of findings) {
        let entry = byVulnerability.get(vulnId);
        if (!entry) {
          const group = { vulnId, severity, cvssScore, summary, findingCount: 0, projectCount: 0, suppressedCount: 0 };
          entry = { group, projects: new Set(), aliases: new Set() };
          byVulnerability.set(vulnId, entry);
        }
        entry.projects.add(projectId);
        for (const alias of aliases) entry.aliases.add(alias);
        entry.group.projectCount = entry.projects.size;
        entry.group.findingCount++;
        if (analysis.suppressed) entry.group.suppressedCount++;
      }
      const groups: FindingGroup[] = [...byVulnerability.values()].map(({ group, aliases }) => ({ ...group, aliases: [...aliases].sort() }))
        .sort((a, b) => compareRank(a, b) || b.findingCount - a.findingCount);
      return { items: groups.slice(offset, offset + limit), total: groups.length };
    },
  };
}
