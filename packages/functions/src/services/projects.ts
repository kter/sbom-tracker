import { createHash } from "node:crypto";
import { Conflict, NotFound } from "../errors.js";
import type { Finding, FindingState, PageOptions, SuppressionFilter, TrackerRepository } from "../repository.js";

export function hashApiKey(rawKey: string): string {
  return createHash("sha256").update(rawKey).digest("hex");
}

export function publicFinding({ pendingNotification, analysisRevision, ...finding }: Finding) {
  const findingId = Buffer.from(JSON.stringify([finding.purl, finding.vulnId])).toString("base64url");
  return { ...finding, findingId };
}

export interface ProjectDependencies {
  repository: TrackerRepository;
  now: () => Date;
  id: () => string;
  keyBytes: () => Buffer;
  uploadUrlTtl: number;
  presignUpload: (key: string, expiresIn: number) => Promise<string>;
}

export function createProjectsService({
  repository, now, id, keyBytes, uploadUrlTtl, presignUpload,
}: ProjectDependencies) {
  async function getProject(projectId: string) {
    const project = await repository.getProject(projectId);
    if (!project) throw new NotFound("Project not found");
    return project;
  }

  return {
    getProject,
    listProjects: (page: PageOptions) => repository.listProjects(page),
    listComponents: (projectId: string, page: PageOptions) => repository.listComponents(projectId, page),
    async createProject(name: string, version: string) {
      const project = {
        id: id(), name, version, createdAt: now().toISOString(), componentCount: 0, openFindingCount: 0,
      };
      if (!await repository.createProject(project)) throw new Conflict("A project with this name and version already exists");
      return project;
    },
    async createUpload(projectId: string) {
      await getProject(projectId);
      const uploadId = id();
      const url = await presignUpload(`sboms/${projectId}/${uploadId}.json`, uploadUrlTtl);
      return { uploadId, url, expiresIn: uploadUrlTtl };
    },
    async listFindings(projectId: string, state: FindingState | "all", page: PageOptions, suppressed: SuppressionFilter) {
      const result = await repository.listFindings(projectId, state, page, suppressed);
      return { ...result, items: result.items.map(publicFinding) };
    },
    async getVulnerability(vulnId: string) {
      const vulnerability = await repository.getVulnerability(vulnId);
      if (!vulnerability) throw new NotFound("Vulnerability not found");
      const projectIds = await repository.projectsForVulnerability(vulnId);
      return { ...vulnerability, projectIds };
    },
    async createApiKey(name: string) {
      const key = `sbt_${keyBytes().toString("base64url")}`;
      const keyId = id();
      await repository.createApiKey(hashApiKey(key), {
        keyId, name, createdAt: now().toISOString(), prefix: key.slice(0, 8),
      });
      return { keyId, name, key };
    },
    listApiKeys: (page: PageOptions) => repository.listApiKeys(page),
    async deleteApiKey(keyId: string) {
      if (!await repository.deleteApiKey(keyId)) throw new NotFound("API key not found");
    },
  };
}
