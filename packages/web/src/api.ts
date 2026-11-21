import type { Analysis, AnalysisJustification, AnalysisResponse, AnalysisState } from "../../core/src/analysis";
import type { SeverityLevel as Severity } from "../../core/src/severity";
import { withQuery } from "./query";

export type { Severity };

export interface Page<T> {
  items: T[];
  nextToken?: string;
}

export interface PageOptions {
  limit?: number;
  nextToken?: string;
}

export interface ProjectInput {
  name: string;
  version?: string;
}

export interface Project {
  id: string;
  name: string;
  version: string;
  createdAt: string;
  lastBomAt?: string;
  componentCount: number;
  openFindingCount: number;
}

export interface ProjectComponent {
  key: string;
  name: string;
  version?: string;
  group?: string;
  purl?: string;
  licenses: string[];
}

export type FindingState = "open" | "resolved";
export type FindingFilter = FindingState | "all";
export type SuppressionFilter = "false" | "all" | "true";

export interface FindingFilters {
  state: FindingFilter;
  suppressed: SuppressionFilter;
}

interface RankedFinding {
  severity: Severity;
  cvssScore?: number;
}

export interface Finding extends RankedFinding {
  findingId: string;
  projectId: string;
  purl: string;
  vulnId: string;
  aliases: string[];
  summary?: string;
  fixedVersion?: string;
  firstSeenAt: string;
  updatedAt: string;
  state: FindingState;
  analysis: Analysis;
}

export interface Vulnerability extends RankedFinding {
  id: string;
  canonicalId?: string;
  modified: string;
  published?: string;
  fetchedAt: string;
  summary?: string;
  aliases: string[];
  cvssVectors: string[];
  cvssV3Score?: number;
  cvssV4Score?: number;
  references: { type: string; url: string }[];
}

export interface PortfolioComponent {
  purl: string;
  type: string;
  namespace?: string;
  name: string;
  version?: string;
  lastCheckedAt?: string;
}

export interface ComponentDetail extends Omit<PortfolioComponent, "lastCheckedAt"> {
  projects: Pick<Project, "id" | "name" | "version">[];
  vulnerabilities: (Pick<Vulnerability, "id" | "severity" | "summary"> & Pick<Finding, "fixedVersion">)[];
}

export interface PortfolioFinding extends Finding {
  projectName: string;
  projectVersion: string;
}

export interface FindingGroup extends RankedFinding {
  vulnId: string;
  aliases: string[];
  summary?: string;
  findingCount: number;
  projectCount: number;
  suppressedCount: number;
}

interface SearchOptions extends PageOptions {
  q?: string;
}

export interface PortfolioFindingOptions extends Partial<FindingFilters> {
  severity?: Severity;
  analysisState?: AnalysisState;
  q?: string;
  offset: number;
  limit: number;
}

export interface OffsetPage<T> {
  items: T[];
  total: number;
}

export interface AnalysisUpdate {
  analysisState?: AnalysisState;
  analysisJustification?: AnalysisJustification;
  analysisResponse?: AnalysisResponse;
  analysisDetails?: string;
  suppressed?: boolean;
  comment?: string;
}

export interface AnalysisResult {
  finding: Finding;
  trail: { timestamp: string; commenter: string; comment: string }[];
}

export class ApiError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

export class UnauthorizedError extends ApiError {
  constructor(message: string) {
    super(401, message);
    this.name = "UnauthorizedError";
  }
}

const projectPath = (id: string) => `/ui/projects/${encodeURIComponent(id)}`;
const analysisPath = (id: string, findingId: string) =>
  `${projectPath(id)}/findings/${encodeURIComponent(findingId)}/analysis`;

export function createApiClient(
  apiUrl: string,
  getIdToken: () => string | undefined,
  onUnauthorized: (message: string) => void,
  fetcher: typeof fetch = fetch,
) {
  const base = apiUrl.replace(/\/+$/, "");

  async function request(path: string, method: "DELETE", signal?: AbortSignal): Promise<void>;
  async function request<T>(path: string, method: "GET" | "POST" | "PUT" | "PATCH", signal?: AbortSignal, body?: object): Promise<T>;
  async function request<T>(path: string, method: string, signal?: AbortSignal, body?: object): Promise<T | void> {
    const token = getIdToken();
    if (!token) {
      const message = "Your session has expired. Sign in again.";
      onUnauthorized(message);
      throw new UnauthorizedError(message);
    }
    const headers = new Headers({ Authorization: `Bearer ${token}` });
    if (body !== undefined) headers.set("Content-Type", "application/json");
    const response = await fetcher(`${base}${path}`, {
      method, headers, signal, body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!response.ok) {
      const data: unknown = await response.json().catch(() => null);
      const message = data && typeof data === "object" && "message" in data && typeof data.message === "string"
        ? data.message
        : `Request failed (HTTP ${response.status}).`;
      if (response.status === 401) {
        onUnauthorized(message);
        throw new UnauthorizedError(message);
      }
      throw new ApiError(response.status, message);
    }
    if (method === "DELETE" && response.status === 204) return;
    return await response.json() as T;
  }

  function listPortfolioFindings(options: PortfolioFindingOptions & { groupBy: "vulnerability" }, signal?: AbortSignal): Promise<OffsetPage<FindingGroup>>;
  function listPortfolioFindings(options: PortfolioFindingOptions & { groupBy?: undefined }, signal?: AbortSignal): Promise<OffsetPage<PortfolioFinding>>;
  function listPortfolioFindings(options: PortfolioFindingOptions & { groupBy?: "vulnerability" }, signal?: AbortSignal) {
    return request<OffsetPage<PortfolioFinding | FindingGroup>>(withQuery("/ui/findings", { ...options }), "GET", signal);
  }

  return {
    listProjects: (page: PageOptions = {}, signal?: AbortSignal) =>
      request<Page<Project>>(withQuery("/ui/projects", { ...page }), "GET", signal),
    createProject: (input: ProjectInput) => request<Project>("/ui/projects", "POST", undefined, input),
    getProject: (id: string, signal?: AbortSignal) => request<Project>(projectPath(id), "GET", signal),
    updateProject: (id: string, input: Partial<ProjectInput>) =>
      request<Project>(projectPath(id), "PATCH", undefined, input),
    deleteProject: (id: string) => request(projectPath(id), "DELETE"),
    listProjectComponents: (id: string, page: PageOptions = {}, signal?: AbortSignal) =>
      request<Page<ProjectComponent>>(withQuery(`${projectPath(id)}/components`, { ...page }), "GET", signal),
    listFindings: (id: string, filters: FindingFilters, page: PageOptions = {}, signal?: AbortSignal) =>
      request<Page<Finding>>(withQuery(`${projectPath(id)}/findings`, { ...page, ...filters }), "GET", signal),
    getAnalysis: (id: string, findingId: string, signal?: AbortSignal) =>
      request<AnalysisResult>(analysisPath(id, findingId), "GET", signal),
    putAnalysis: (id: string, findingId: string, update: AnalysisUpdate) =>
      request<AnalysisResult>(analysisPath(id, findingId), "PUT", undefined, update),
    listComponents: (options: SearchOptions = {}, signal?: AbortSignal) =>
      request<Page<PortfolioComponent>>(withQuery("/ui/components", { ...options }), "GET", signal),
    getComponent: (purl: string, signal?: AbortSignal) =>
      request<ComponentDetail>(withQuery("/ui/component", { purl }), "GET", signal),
    listVulnerabilities: (options: SearchOptions & { severity?: Severity } = {}, signal?: AbortSignal) =>
      request<Page<Vulnerability & { affectedProjectCount: number }>>(withQuery("/ui/vulnerabilities", { ...options }), "GET", signal),
    listPortfolioFindings,
    getVulnerability: (id: string, signal?: AbortSignal) =>
      request<Vulnerability & { projectIds: string[] }>(`/ui/vulns/${encodeURIComponent(id)}`, "GET", signal),
  };
}

export type Api = ReturnType<typeof createApiClient>;
