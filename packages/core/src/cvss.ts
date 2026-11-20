import type { SeverityLevel } from "./severity.js";

const attackVector = new Map([["N", 0.85], ["A", 0.62], ["L", 0.55], ["P", 0.2]]);
const attackComplexity = new Map([["L", 0.77], ["H", 0.44]]);
const privilegesUnchanged = new Map([["N", 0.85], ["L", 0.62], ["H", 0.27]]);
const privilegesChanged = new Map([["N", 0.85], ["L", 0.68], ["H", 0.5]]);
const userInteraction = new Map([["N", 0.85], ["R", 0.62]]);
const impactWeight = new Map([["H", 0.56], ["L", 0.22], ["N", 0]]);
const extraMetrics = new Set(["E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"]);

function roundup(value: number): number {
  const scaled = Math.round(value * 100000);
  return scaled % 10000 === 0 ? scaled / 100000 : (Math.floor(scaled / 10000) + 1) / 10;
}

export function cvss3BaseScore(vector: string): number | null {
  const [version, ...segments] = vector.split("/");
  if (version !== "CVSS:3.0" && version !== "CVSS:3.1") return null;

  const metrics = new Map<string, string>();
  for (const segment of segments) {
    const [name, value, extra] = segment.split(":");
    if (!name || !value || extra !== undefined) return null;
    if (extraMetrics.has(name)) continue;
    if (metrics.has(name)) return null;
    metrics.set(name, value);
  }
  if (metrics.size !== 8) return null;

  const av = attackVector.get(metrics.get("AV") ?? "");
  const ac = attackComplexity.get(metrics.get("AC") ?? "");
  const scope = metrics.get("S");
  const pr = (scope === "C" ? privilegesChanged : privilegesUnchanged).get(metrics.get("PR") ?? "");
  const ui = userInteraction.get(metrics.get("UI") ?? "");
  const confidentiality = impactWeight.get(metrics.get("C") ?? "");
  const integrity = impactWeight.get(metrics.get("I") ?? "");
  const availability = impactWeight.get(metrics.get("A") ?? "");
  if ((scope !== "U" && scope !== "C") || av === undefined || ac === undefined || pr === undefined ||
      ui === undefined || confidentiality === undefined || integrity === undefined || availability === undefined) return null;

  const iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  return roundup(Math.min((scope === "C" ? 1.08 : 1) * (impact + exploitability), 10));
}

export function cvssSeverity(score: number): SeverityLevel {
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MEDIUM";
  if (score >= 0.1) return "LOW";
  return "UNKNOWN";
}
