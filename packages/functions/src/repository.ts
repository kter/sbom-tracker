import type { AffectedRange, Analysis, BomComponent, FindingKey, OsvVulnerability, SeverityLevel } from "@sbom-tracker/core";

export interface Project {
  id: string;
  name: string;
  version: string;
  createdAt: string;
  lastBomAt?: string;
  componentCount: number;
  openFindingCount: number;
}

export interface ProjectComponent extends Omit<BomComponent, "bomRef"> {
  key: string;
}

export type FindingState = "open" | "resolved";
export type SuppressionFilter = "false" | "true" | "all";

export interface Finding extends FindingKey {
  projectId: string;
  state: FindingState;
  severity: SeverityLevel;
  cvssScore?: number;
  fixedVersion?: string;
  summary?: string;
  aliases: string[];
  firstSeenAt: string;
  updatedAt: string;
  analysis: Analysis;
  analysisRevision?: string;
  pendingNotification?: string;
}

export interface AuditEntry {
  timestamp: string;
  commenter: string;
  comment: string;
}

export interface TrackedPackage {
  purl: string;
  lastCheckedAt?: string;
}

export interface Vulnerability {
  id: string;
  canonicalId?: string;
  groupedAliases?: string[];
  modified: string;
  published?: string;
  summary?: string;
  aliases: string[];
  severity: SeverityLevel;
  cvssVectors: string[];
  cvssScore?: number;
  cvssV3Score?: number;
  cvssV4Score?: number;
  scoringVersion: number;
  affectedRanges?: AffectedRange[];
  references: NonNullable<OsvVulnerability["references"]>;
  fetchedAt: string;
}

export interface PageOptions {
  limit?: number;
  nextToken?: string;
}

export interface Page<T> {
  items: T[];
  nextToken?: string;
}

export class InvalidPageToken extends Error {
  constructor() {
    super("Invalid nextToken");
  }
}

export interface TrackerRepository {
  getProject(id: string): Promise<Project | undefined>;
  listProjects(page: PageOptions): Promise<Page<Project>>;
  createProject(project: Project): Promise<boolean>;
  updateProject(project: Project, update: Pick<Project, "name" | "version">): Promise<boolean>;
  deleteProject(id: string, now: string): Promise<void>;
  acquireIngestLease(id: string, uploadedAt: string, token: string, now: string, expiresAt: string): Promise<boolean>;
  updateProjectBom(id: string, lastBomAt: string, componentCount: number, token: string): Promise<boolean>;
  releaseIngestLease(id: string, token: string): Promise<void>;

  listComponents(id: string, page: PageOptions): Promise<Page<ProjectComponent>>;
  writeComponents(id: string, upserts: ProjectComponent[], deletes: string[]): Promise<void>;
  projectsForPurl(purl: string): Promise<string[]>;

  getFinding(projectId: string, key: FindingKey): Promise<Finding | undefined>;
  listFindings(projectId: string, state: FindingState | "all", page: PageOptions, suppressed?: SuppressionFilter): Promise<Page<Finding>>;
  findingsForPurl(projectId: string, purl: string): Promise<Finding[]>;
  projectsForVulnerability(id: string): Promise<string[]>;
  openFinding(finding: Finding, previous: Finding | undefined): Promise<boolean>;
  updateFindingDetails(finding: Finding, update: Pick<Finding, "severity" | "cvssScore" | "summary" | "aliases" | "fixedVersion">): Promise<void>;
  setFindingState(finding: Finding, state: FindingState, updatedAt: string): Promise<boolean>;
  supersedeFinding(finding: Finding, canonical: Finding, timestamp: string): Promise<boolean>;
  finishAliasMerges(projectId: string, purl: string): Promise<void>;
  clearFindingNotification(finding: Finding, pendingNotification: string): Promise<void>;
  listAuditTrail(projectId: string, key: FindingKey): Promise<AuditEntry[]>;
  writeAnalysis(finding: Finding, analysis: Analysis, audit: {
    timestamp: string; commenter: string; comments: string[];
  }): Promise<boolean>;

  getPackage(purl: string): Promise<TrackedPackage | undefined>;
  ensurePackage(purl: string): Promise<void>;
  markPackageChecked(purl: string, checkedAt: string): Promise<void>;
  listPackages(before: string | undefined, page: PageOptions): Promise<Page<TrackedPackage>>;

  getVulnerability(id: string): Promise<Vulnerability | undefined>;
  cacheVulnerability(vulnerability: Vulnerability): Promise<boolean>;
  markVulnerabilityAlias(id: string, canonicalId: string): Promise<void>;
  addVulnerabilityAliases(id: string, aliases: string[]): Promise<void>;
  listVulnerabilities(page: PageOptions): Promise<Page<Vulnerability>>;
}

export async function* allItems<T>(fetchPage: (options: PageOptions) => Promise<Page<T>>) {
  let nextToken: string | undefined;
  do {
    const page = await fetchPage({ limit: 200, nextToken });
    yield* page.items;
    nextToken = page.nextToken;
  } while (nextToken);
}
