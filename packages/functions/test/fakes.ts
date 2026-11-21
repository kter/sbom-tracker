import type { APIGatewayProxyEventV2, SQSEvent } from "aws-lambda";
import { analysisChangeComments, DEFAULT_ANALYSIS } from "@sbom-tracker/core";
import { Conflict, NotFound } from "../src/errors.js";
import type {
  AuditEntry, Finding, Page, PageOptions, Project, ProjectComponent, TrackedPackage, TrackerRepository, Vulnerability,
} from "../src/repository.js";

export const timestamp = "2026-11-19T00:00:00.000Z";
export const now = () => new Date(timestamp);

export function project(id = "p1"): Project {
  return { id, name: id, version: "", createdAt: timestamp, componentCount: 0, openFindingCount: 0 };
}

export function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    projectId: "p1", purl: "pkg:npm/library@1", vulnId: "OSV-1", state: "open", severity: "HIGH",
    aliases: [], firstSeenAt: timestamp, updatedAt: timestamp, analysis: DEFAULT_ANALYSIS, ...overrides,
  };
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
  const auditTrails = new Map<string, AuditEntry[]>();
  const packages = new Map<string, TrackedPackage>();
  type CachedVulnerability = Omit<Vulnerability, "scoringVersion"> & Partial<Pick<Vulnerability, "scoringVersion">>;
  const vulnerabilities = new Map<string, CachedVulnerability>();
  const findingId = (id: string, purl: string, vulnId: string) => JSON.stringify([id, purl, vulnId]);

  function vulnerabilityRecord({ scoringVersion = 1, ...value }: CachedVulnerability): Vulnerability {
    return { ...value, scoringVersion };
  }

  function storeFinding(finding: Finding) {
    const key = findingId(finding.projectId, finding.purl, finding.vulnId);
    const previous = findings.get(key);
    findings.set(key, finding);
    const owner = projects.get(finding.projectId);
    if (owner) {
      owner.openFindingCount += Number(finding.state === "open" && !finding.analysis.suppressed) -
        Number(previous?.state === "open" && !previous.analysis.suppressed);
    }
  }

  const repository: TrackerRepository = {
    async getProject(id) { return projects.get(id); },
    async listProjects(options) { return page([...projects.values()], options); },
    async createProject(value) {
      if ([...projects.values()].some(({ name, version }) => name === value.name && version === value.version)) return false;
      projects.set(value.id, value);
      return true;
    },
    async updateProject(project, update) {
      const current = projects.get(project.id);
      if (!current || current.name !== project.name || current.version !== project.version) return false;
      if ([...projects.values()].some(({ id, name, version }) =>
        id !== project.id && name === update.name && version === update.version)) {
        throw new Conflict("A project with this name and version already exists");
      }
      projects.set(project.id, { ...current, ...update });
      return true;
    },
    async deleteProject(id, now) {
      const lease = ingestLeases.get(id);
      if (lease && lease.expiresAt > now) throw new Conflict("An SBOM is being ingested. Please retry shortly.");
      let found = projects.delete(id);
      ingestLeases.delete(id);
      if (components.get(id)?.size) found = true;
      components.delete(id);
      for (const [key, finding] of findings) {
        if (finding.projectId === id) {
          findings.delete(key);
          found = true;
        }
      }
      for (const key of auditTrails.keys()) {
        if (JSON.parse(key)[0] === id) {
          auditTrails.delete(key);
          found = true;
        }
      }
      if (!found) throw new NotFound("Project not found");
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
    async listFindings(id, state, options, suppressed = "all") {
      return page([...findings.values()].filter((finding) =>
        finding.projectId === id && (state === "all" || finding.state === state) &&
        (suppressed === "all" || finding.analysis.suppressed === (suppressed === "true"))), options);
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
      if (existing?.state !== previous?.state || existing?.analysis.suppressed !== previous?.analysis.suppressed ||
          !components.get(finding.projectId)?.has(finding.purl)) return false;
      storeFinding(existing ? { ...finding, analysis: existing.analysis, analysisRevision: existing.analysisRevision } : finding);
      return true;
    },
    async updateFindingDetails(finding, { severity, cvssScore, summary, aliases, fixedVersion }) {
      const key = findingId(finding.projectId, finding.purl, finding.vulnId);
      const existing = findings.get(key);
      if (existing?.state === "open") {
        const updated = { ...existing, severity, cvssScore, summary, aliases, fixedVersion };
        if (cvssScore === undefined) delete updated.cvssScore;
        if (summary === undefined) delete updated.summary;
        if (fixedVersion === undefined) delete updated.fixedVersion;
        findings.set(key, updated);
      }
    },
    async setFindingState(finding, state, updatedAt) {
      const existing = findings.get(findingId(finding.projectId, finding.purl, finding.vulnId));
      if (!existing || existing.state !== finding.state || existing.analysis.suppressed !== finding.analysis.suppressed) return false;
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
    async listAuditTrail(id, { purl, vulnId }) { return [...(auditTrails.get(findingId(id, purl, vulnId)) ?? [])]; },
    async supersedeFinding(finding, canonical, timestamp) {
      const key = findingId(finding.projectId, finding.purl, finding.vulnId);
      const canonicalKey = findingId(canonical.projectId, canonical.purl, canonical.vulnId);
      if (finding !== findings.get(key) || canonical !== findings.get(canonicalKey)) return false;
      const entries = auditTrails.get(key) ?? [];
      const hasAnalysis = analysisChangeComments(DEFAULT_ANALYSIS, finding.analysis).length > 0;
      if (hasAnalysis || entries.length) {
        const carry = analysisChangeComments(DEFAULT_ANALYSIS, canonical.analysis).length === 0;
        const analysis = carry ? finding.analysis : canonical.analysis;
        const at = new Date(Math.max(Date.parse(timestamp), Date.parse(canonical.updatedAt),
          canonical.analysisRevision ? Date.parse(canonical.analysisRevision) + 1 : 0,
          ...entries.map((entry) => Date.parse(entry.timestamp) + 1))).toISOString();
        const updated = { ...canonical, analysis, updatedAt: at, analysisRevision: at };
        if (analysis.suppressed) delete updated.pendingNotification;
        storeFinding(updated);
        auditTrails.set(canonicalKey, [...(auditTrails.get(canonicalKey) ?? []), ...(carry ? entries : []), {
          timestamp: at, commenter: "system",
          comment: carry ? `Merged from ${finding.vulnId} (alias of ${canonical.vulnId})`
            : `Alias ${finding.vulnId} merged; its analysis was not carried over`,
        }]);
      }
      const owner = projects.get(finding.projectId);
      if (owner && finding.state === "open" && !finding.analysis.suppressed) owner.openFindingCount--;
      findings.delete(key);
      auditTrails.delete(key);
      return true;
    },
    async finishAliasMerges() {},
    async writeAnalysis(finding, analysis, { timestamp, commenter, comments }) {
      const key = findingId(finding.projectId, finding.purl, finding.vulnId);
      const existing = findings.get(key);
      if (!existing || existing.state !== finding.state || existing.updatedAt !== finding.updatedAt ||
          existing.analysisRevision !== finding.analysisRevision) return false;
      const updated = { ...existing, analysis, analysisRevision: timestamp, updatedAt: timestamp };
      if (analysis.suppressed && !existing.analysis.suppressed) delete updated.pendingNotification;
      storeFinding(updated);
      const trail = auditTrails.get(key) ?? [];
      trail.push(...comments.map((comment) => ({ timestamp, commenter, comment })));
      auditTrails.set(key, trail);
      return true;
    },
    async getPackage(purl) { return packages.get(purl); },
    async ensurePackage(purl) { if (!packages.has(purl)) packages.set(purl, { purl }); },
    async markPackageChecked(purl, lastCheckedAt) { packages.set(purl, { purl, lastCheckedAt }); },
    async listPackages(before, options) {
      return page([...packages.values()].filter((item) => before === undefined || (item.lastCheckedAt ?? "0") < before), options);
    },
    async getVulnerability(id) {
      const value = vulnerabilities.get(id);
      return value && vulnerabilityRecord(value);
    },
    async cacheVulnerability(value) {
      const old = vulnerabilities.get(value.id);
      if (old && (old.modified > value.modified ||
          (old.modified === value.modified && (old.scoringVersion ?? 1) >= value.scoringVersion))) return false;
      vulnerabilities.set(value.id, { ...value, canonicalId: old?.canonicalId, groupedAliases: old?.groupedAliases });
      return true;
    },
    async markVulnerabilityAlias(id, canonicalId) {
      const value = vulnerabilities.get(id);
      if (value) vulnerabilities.set(id, { ...value, canonicalId });
    },
    async addVulnerabilityAliases(id, aliases) {
      const value = vulnerabilities.get(id);
      if (value) vulnerabilities.set(id, { ...value, groupedAliases: [...new Set([...(value.groupedAliases ?? []), ...aliases])] });
    },
    async listVulnerabilities(options) {
      const key = ({ published, modified, id }: CachedVulnerability) => `${published ?? modified}#${id}`;
      return page([...vulnerabilities.values()].filter((item) => !item.canonicalId)
        .sort((a, b) => key(b).localeCompare(key(a))).map(vulnerabilityRecord), options);
    },
  };

  return { repository, projects, components, storeFinding, findings, packages, vulnerabilities };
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
