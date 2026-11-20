import { Conflict, NotFound } from "../errors.js";
import type { Finding, FindingState, PageOptions, SuppressionFilter, TrackerRepository } from "../repository.js";

export function publicFinding({ pendingNotification, analysisRevision, ...finding }: Finding) {
  const findingId = Buffer.from(JSON.stringify([finding.purl, finding.vulnId])).toString("base64url");
  return { ...finding, findingId };
}

interface ProjectDependencies {
  repository: TrackerRepository;
  now: () => Date;
  id: () => string;
}

export function createProjectsService({ repository, now, id }: ProjectDependencies) {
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
  };
}
