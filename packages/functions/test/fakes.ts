import type { APIGatewayProxyEventV2, APIGatewayRequestAuthorizerEventV2, SQSEvent } from "aws-lambda";
import type {
  ApiKey, Finding, Page, PageOptions, Project, ProjectComponent, TrackedPackage, TrackerRepository, Vulnerability,
} from "../src/repository.js";

export const timestamp = "2026-11-19T00:00:00.000Z";
export const now = () => new Date(timestamp);

export function project(id = "p1"): Project {
  return { id, name: id, version: "", createdAt: timestamp, componentCount: 0, openFindingCount: 0 };
}

function page<T>(items: T[], { limit = 50, nextToken }: PageOptions): Page<T> {
  const start = nextToken === undefined ? 0 : Number(nextToken);
  const end = start + limit;
  return { items: items.slice(start, end), ...(end < items.length ? { nextToken: String(end) } : {}) };
}

export function memory() {
  const projects = new Map<string, Project>();
  const ingestLeases = new Map<string, { token: string; expiresAt: string }>();
  const components = new Map<string, Map<string, ProjectComponent>>();
  const findings = new Map<string, Finding>();
  const packages = new Map<string, TrackedPackage>();
  const vulnerabilities = new Map<string, Vulnerability>();
  const apiKeys = new Map<string, ApiKey>();
  const findingId = (id: string, purl: string, vulnId: string) => JSON.stringify([id, purl, vulnId]);

  function storeFinding(finding: Finding) {
    const key = findingId(finding.projectId, finding.purl, finding.vulnId);
    const previous = findings.get(key);
    findings.set(key, finding);
    const owner = projects.get(finding.projectId);
    if (owner) owner.openFindingCount += Number(finding.state === "open") - Number(previous?.state === "open");
  }

  const repository: TrackerRepository = {
    async getProject(id) { return projects.get(id); },
    async listProjects(options) { return page([...projects.values()], options); },
    async createProject(value) {
      if ([...projects.values()].some(({ name, version }) => name === value.name && version === value.version)) return false;
      projects.set(value.id, value);
      return true;
    },
    async acquireIngestLease(id, uploadedAt, token, now, expiresAt) {
      const existing = projects.get(id);
      const lease = ingestLeases.get(id);
      if (!existing || (existing.lastBomAt && existing.lastBomAt > uploadedAt) || (lease && lease.expiresAt > now)) {
        return false;
      }
      ingestLeases.set(id, { token, expiresAt });
      return true;
    },
    async updateProjectBom(id, lastBomAt, componentCount, token) {
      const existing = projects.get(id);
      if (!existing || ingestLeases.get(id)?.token !== token) return false;
      Object.assign(existing, { lastBomAt, componentCount });
      return true;
    },
    async releaseIngestLease(id, token) {
      if (ingestLeases.get(id)?.token === token) ingestLeases.delete(id);
    },
    async listComponents(id, options) { return page([...(components.get(id)?.values() ?? [])], options); },
    async writeComponents(id, upserts, deletes) {
      const existing = components.get(id) ?? new Map<string, ProjectComponent>();
      for (const key of deletes) existing.delete(key);
      for (const item of upserts) existing.set(item.key, item);
      components.set(id, existing);
    },
    async projectsForPurl(purl) {
      return [...components].filter(([, values]) => values.has(purl)).map(([id]) => id);
    },
    async getFinding(id, { purl, vulnId }) { return findings.get(findingId(id, purl, vulnId)); },
    async listFindings(id, state, options) {
      return page([...findings.values()].filter((finding) =>
        finding.projectId === id && (state === "all" || finding.state === state)), options);
    },
    async findingsForPurl(id, purl) {
      return [...findings.values()].filter((finding) => finding.projectId === id && finding.purl === purl);
    },
    async projectsForVulnerability(id) {
      return [...new Set([...findings.values()].filter((finding) =>
        finding.vulnId === id && finding.state !== "resolved").map(({ projectId }) => projectId))];
    },
    async openFinding(finding, previous) {
      const existing = findings.get(findingId(finding.projectId, finding.purl, finding.vulnId));
      if (existing?.state !== previous?.state || !components.get(finding.projectId)?.has(finding.purl)) return false;
      storeFinding(finding);
      return true;
    },
    async setFindingState(finding, state, updatedAt) {
      const existing = findings.get(findingId(finding.projectId, finding.purl, finding.vulnId));
      if (!existing || existing.state !== finding.state) return false;
      storeFinding({ ...existing, state, updatedAt });
      return true;
    },
    async clearFindingNotification(finding, token) {
      const key = findingId(finding.projectId, finding.purl, finding.vulnId);
      const existing = findings.get(key);
      if (existing?.pendingNotification === token) {
        const { pendingNotification, ...cleared } = existing;
        findings.set(key, cleared);
      }
    },
    async ensurePackage(purl) { if (!packages.has(purl)) packages.set(purl, { purl }); },
    async markPackageChecked(purl, lastCheckedAt) { packages.set(purl, { purl, lastCheckedAt }); },
    async listPackages(before, options) {
      return page([...packages.values()].filter((item) => (item.lastCheckedAt ?? "0") < before), options);
    },
    async getVulnerability(id) { return vulnerabilities.get(id); },
    async cacheVulnerability(value) { vulnerabilities.set(value.id, value); },
    async getApiKey(hash) { return apiKeys.get(hash); },
    async createApiKey(hash, key) { apiKeys.set(hash, key); },
    async listApiKeys(options) { return page([...apiKeys.values()], options); },
    async deleteApiKey(id) {
      for (const [hash, key] of apiKeys) if (key.keyId === id) return apiKeys.delete(hash);
      return false;
    },
  };

  return { repository, projects, components, storeFinding, findings, packages, vulnerabilities, apiKeys };
}

export function sqs(...messages: [id: string, payload: unknown][]): SQSEvent {
  return {
    Records: messages.map(([messageId, payload]) => ({
      messageId, body: JSON.stringify(payload), receiptHandle: "", attributes: {
        ApproximateReceiveCount: "1", SentTimestamp: "", SenderId: "", ApproximateFirstReceiveTimestamp: "",
      },
      messageAttributes: {}, md5OfBody: "", eventSource: "aws:sqs", eventSourceARN: "", awsRegion: "",
    })),
  };
}

export function http(
  method: string, rawPath: string, options: Partial<APIGatewayProxyEventV2> = {},
): APIGatewayProxyEventV2 {
  return {
    version: "2.0", routeKey: "$default", rawPath, rawQueryString: "", headers: {}, isBase64Encoded: false,
    requestContext: {
      accountId: "", apiId: "", domainName: "", domainPrefix: "", requestId: "", routeKey: "$default",
      stage: "$default", time: "", timeEpoch: 0,
      http: { method, path: rawPath, protocol: "HTTP/1.1", sourceIp: "", userAgent: "" },
    },
    ...options,
  };
}

export function auth(headers: APIGatewayRequestAuthorizerEventV2["headers"]): APIGatewayRequestAuthorizerEventV2 {
  const { requestContext } = http("GET", "/v1/projects/p1/findings");
  return {
    version: "2.0", type: "REQUEST", routeArn: "", identitySource: [], routeKey: "$default", cookies: [],
    rawPath: requestContext.http.path, rawQueryString: "", headers, requestContext,
  };
}
