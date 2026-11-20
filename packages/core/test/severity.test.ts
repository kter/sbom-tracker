import { describe, expect, it } from "vitest";
import { deriveSeverity } from "../src/index.js";
import type { OsvVulnerability } from "../src/index.js";

const vulnerability = { id: "OSV-1", modified: "2026-01-01T00:00:00Z" };

describe("deriveSeverity", () => {
  it.each([
    ["CRITICAL", "CRITICAL"],
    ["HIGH", "HIGH"],
    ["MODERATE", "MEDIUM"],
    ["MEDIUM", "MEDIUM"],
    ["LOW", "LOW"],
    ["UNRECOGNIZED", "UNKNOWN"],
  ])("maps database_specific.severity %s to %s", (severity, level) => {
    expect(deriveSeverity({ ...vulnerability, database_specific: { severity } })).toEqual({ level, cvssVectors: [] });
  });

  it("collects the vectors with or without a database-specific severity", () => {
    const details: OsvVulnerability = {
      ...vulnerability,
      severity: [
        { score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N" },
        { type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
        { type: "CVSS_V4", score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" },
      ],
    };
    const cvssVectors = details.severity!.map(({ score }) => score);

    expect(deriveSeverity(details)).toEqual({ level: "CRITICAL", cvssVectors, cvssScore: 9.8 });
    expect(deriveSeverity({ ...details, database_specific: { severity: "LOW" } }))
      .toEqual({ level: "LOW", cvssVectors, cvssScore: 9.8 });
    expect(deriveSeverity({ ...details, severity: [details.severity![0]!] })).toMatchObject({ level: "UNKNOWN", cvssScore: 0 });
    expect(deriveSeverity({ ...details, severity: [details.severity![2]!] }))
      .toEqual({ level: "UNKNOWN", cvssVectors: [cvssVectors[2]] });
  });
});
