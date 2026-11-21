import type { Vulnerability } from "./api";

export function cvssScoreVersion({ cvssV3Score, cvssV4Score }: Pick<Vulnerability, "cvssV3Score" | "cvssV4Score">) {
  if (cvssV4Score !== undefined) return "v4";
  if (cvssV3Score !== undefined) return "v3";
  return undefined;
}

export function cvssVectorLabel(vector: string): string {
  const version = /^CVSS:(\d+\.\d+)\//.exec(vector)?.[1];
  return version ? `CVSS v${version}` : "CVSS (version unknown)";
}
