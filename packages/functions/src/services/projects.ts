import { BadRequest, Conflict, NotFound } from "../errors.js";
import type { Finding, FindingState, PageOptions, Project, SuppressionFilter, TrackerRepository, Vulnerability } from "../repository.js";

export function publicFinding({ pendingNotification, analysisRevision, ...finding }: Finding) {
  const findingId = Buffer.from(JSON.stringify([finding.purl, finding.vulnId])).toString("base64url");
  return { ...finding, findingId };
}

export function publicVulnerability({ scoringVersion, groupedAliases, affectedRanges, ...vulnerability }: Vulnerability) {
  if (!groupedAliases) return vulnerability;
  return { ...vulnerability, aliases: [...new Set([...vulnerability.aliases, ...groupedAliases])].sort() };
}

interface ProjectDependencies {
  repository: TrackerRepository;
  now: () => Date;
  id: () => string;
}

function validateNameVersionLength(name: string, version: string) {
  if (Buffer.byteLength(`${name}#${version}`) > 1024) throw new BadRequest("name and version are too long");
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
      validateNameVersionLength(name, version);
      const project = {
        id: id(), name, version, createdAt: now().toISOString(), componentCount: 0, openFindingCount: 0,
      };
      if (!await repository.createProject(project)) throw new Conflict("A project with this name and version already exists");
      return project;
    },
    async updateProject(projectId: string, update: Partial<Pick<Project, "name" | "version">>) {
      for (let retry = 0; retry <= 3; retry++) {
        const project = await getProject(projectId);
        const name = update.name ?? project.name;
        const version = update.version ?? project.version;
        if (name === project.name && version === project.version) return project;
        validateNameVersionLength(name, version);
        if (await repository.updateProject(project, { name, version })) return { ...project, name, version };
      }
      throw new Conflict("Project changed concurrently. Please try again.");
    },
    deleteProject: (projectId: string) => repository.deleteProject(projectId, now().toISOString()),
    async listFindings(projectId: string, state: FindingState | "all", page: PageOptions, suppressed: SuppressionFilter) {
      const result = await repository.listFindings(projectId, state, page, suppressed);
      return { ...result, items: result.items.map(publicFinding) };
    },
    async getVulnerability(vulnId: string) {
      const vulnerability = await repository.getVulnerability(vulnId);
      if (!vulnerability) throw new NotFound("Vulnerability not found");
      const projectIds = await repository.projectsForVulnerability(vulnId);
      return { ...publicVulnerability(vulnerability), projectIds };
    },
  };
}
