import { analysisChangeComments } from "@sbom-tracker/core";
import type { Analysis, AnalysisJustification, AnalysisResponse, AnalysisState, FindingKey } from "@sbom-tracker/core";
import { Conflict, NotFound } from "../errors.js";
import type { Finding, TrackerRepository } from "../repository.js";
import { publicFinding } from "./projects.js";

export interface AnalysisUpdate {
  analysisState?: AnalysisState;
  analysisJustification?: AnalysisJustification;
  analysisResponse?: AnalysisResponse;
  analysisDetails?: string;
  suppressed?: boolean;
  comment?: string;
}

export function createAnalysisService(repository: TrackerRepository) {
  async function getFinding(projectId: string, key: FindingKey) {
    const finding = await repository.getFinding(projectId, key);
    if (!finding) throw new NotFound("Finding not found");
    return finding;
  }

  async function result(finding: Finding) {
    const { analysisRevision } = finding;
    const trail = analysisRevision
      ? (await repository.listAuditTrail(finding.projectId, finding))
        .filter(({ timestamp }) => timestamp <= analysisRevision)
        .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
      : [];
    return { finding: publicFinding(finding), trail };
  }

  return {
    async getAnalysis(projectId: string, key: FindingKey) {
      return result(await getFinding(projectId, key));
    },
    async recordAnalysis(projectId: string, key: FindingKey, update: AnalysisUpdate, commenter: string, now: Date) {
      for (let retry = 0; retry <= 3; retry++) {
        const finding = await getFinding(projectId, key);
        const current = finding.analysis;
        const details = update.analysisDetails === undefined ? current.details : update.analysisDetails || undefined;
        const analysis: Analysis = {
          state: update.analysisState ?? current.state,
          justification: update.analysisJustification ?? current.justification,
          response: update.analysisResponse ?? current.response,
          ...(details === undefined ? {} : { details }),
          suppressed: update.suppressed ?? current.suppressed,
        };
        const comments = analysisChangeComments(current, analysis);
        if (update.comment) comments.push(update.comment);
        if (!comments.length) return result(finding);

        // A strictly increasing audit timestamp doubles as the optimistic revision.
        const timestamp = new Date(Math.max(
          now.getTime(), Date.parse(finding.updatedAt),
          finding.analysisRevision ? Date.parse(finding.analysisRevision) + 1 : 0,
        )).toISOString();
        if (await repository.writeAnalysis(finding, analysis, { timestamp, commenter, comments })) {
          return result({ ...finding, analysis, analysisRevision: timestamp, updatedAt: timestamp });
        }
      }
      throw new Conflict("Finding changed concurrently");
    },
  };
}
