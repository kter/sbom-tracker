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

export type FindingState = "open" | "suppressed" | "resolved";
export type FindingFilter = FindingState | "all";
export type EditableFindingState = "open" | "suppressed";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export interface Finding {
  findingId: string;
  projectId: string;
  purl: string;
  vulnId: string;
  severity: Severity;
  summary?: string;
  firstSeenAt: string;
  updatedAt: string;
  state: FindingState;
}

export interface Vulnerability {
  id: string;
  modified: string;
  fetchedAt: string;
  summary?: string;
  severity: Severity;
  aliases: string[];
  cvssVectors: string[];
  references: { type: string; url: string }[];
  projectIds: string[];
}

export interface ApiKey {
  keyId: string;
  name: string;
  createdAt: string;
  prefix: string;
}

export interface CreatedApiKey {
  keyId: string;
  name: string;
  key: string;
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

function withQuery(path: string, { limit, nextToken }: PageOptions, state?: FindingFilter) {
  const params = new URLSearchParams();
  if (limit !== undefined) params.set("limit", String(limit));
  if (nextToken !== undefined) params.set("nextToken", nextToken);
  if (state !== undefined) params.set("state", state);
  const query = params.toString();
  return query ? `${path}?${query}` : path;
}

const projectPath = (id: string) => `/ui/projects/${encodeURIComponent(id)}`;

export function createApiClient(
  apiUrl: string,
  getAccessToken: () => string | undefined,
  onUnauthorized: (message: string) => void,
  fetcher: typeof fetch = fetch,
) {
  const base = apiUrl.replace(/\/+$/, "");

  async function request<T>(path: string, method: string, signal?: AbortSignal, body?: object): Promise<T> {
    const token = getAccessToken();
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
    return (response.status === 204 ? undefined : await response.json()) as T;
  }

  return {
    listProjects: (page: PageOptions = {}, signal?: AbortSignal) =>
      request<Page<Project>>(withQuery("/ui/projects", page), "GET", signal),
    createProject: (input: ProjectInput) => request<Project>("/ui/projects", "POST", undefined, input),
    getProject: (id: string, signal?: AbortSignal) => request<Project>(projectPath(id), "GET", signal),
    listComponents: (id: string, page: PageOptions = {}, signal?: AbortSignal) =>
      request<Page<ProjectComponent>>(withQuery(`${projectPath(id)}/components`, page), "GET", signal),
    listFindings: (id: string, state: FindingFilter, page: PageOptions = {}, signal?: AbortSignal) =>
      request<Page<Finding>>(withQuery(`${projectPath(id)}/findings`, page, state), "GET", signal),
    setFindingState: (id: string, findingId: string, state: EditableFindingState) =>
      request<Finding>(`${projectPath(id)}/findings/${encodeURIComponent(findingId)}`, "PATCH", undefined, { state }),
    getVulnerability: (id: string, signal?: AbortSignal) =>
      request<Vulnerability>(`/ui/vulns/${encodeURIComponent(id)}`, "GET", signal),
    listApiKeys: (page: PageOptions = {}, signal?: AbortSignal) =>
      request<Page<ApiKey>>(withQuery("/ui/api-keys", page), "GET", signal),
    createApiKey: (name: string) => request<CreatedApiKey>("/ui/api-keys", "POST", undefined, { name }),
    deleteApiKey: (keyId: string) => request<void>(`/ui/api-keys/${encodeURIComponent(keyId)}`, "DELETE"),
  };
}

export type Api = ReturnType<typeof createApiClient>;
