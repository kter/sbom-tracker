import { createHash } from "node:crypto";
import type { FindingKey } from "@sbom-tracker/core";
import type { Finding, FindingState, PageOptions, TrackerRepository } from "../repository.js";

export class NotFound extends Error {}
export class Conflict extends Error {}

export function hashApiKey(rawKey: string): string {
  return createHash("sha256").update(rawKey).digest("hex");
}

function publicFinding({ pendingNotification, ...finding }: Finding) {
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
    async listFindings(projectId: string, state: FindingState | "all", page: PageOptions) {
      const result = await repository.listFindings(projectId, state, page);
      return { ...result, items: result.items.map(publicFinding) };
    },
    async setFindingState(projectId: string, key: FindingKey, state: "open" | "suppressed") {
      for (let attempt = 0; attempt < 3; attempt++) {
        const finding = await repository.getFinding(projectId, key);
        if (!finding) throw new NotFound("Finding not found");
        if (finding.state === "resolved") throw new Conflict("Resolved findings cannot be changed manually");
        if (finding.state === state) return publicFinding(finding);
        const updatedAt = now().toISOString();
        if (await repository.setFindingState(finding, state, updatedAt)) {
          return publicFinding({ ...finding, state, updatedAt });
        }
      }
      throw new Conflict("Finding changed concurrently");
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
