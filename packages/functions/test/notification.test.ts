import { SEVERITY_LEVELS } from "@sbom-tracker/core";
import { describe, expect, it } from "vitest";
import { formatFindingsNotification } from "../src/services/notification.js";
import { finding } from "./fakes.js";

const webUrl = "https://sbom-tracker.dev.devtools.site";
const projects = new Map([["p1", { name: "whiskey", version: "1.0" }]]);

describe("formatFindingsNotification", () => {
  it("puts the fixed version directly after the purl when available", () => {
    const { body } = formatFindingsNotification([
      finding({ purl: "pkg:npm/minimist@1.2.0", fixedVersion: "1.2.6", summary: "First summary" }),
      finding({ vulnId: "OSV-2", purl: "pkg:pypi/pillow@12.2.0", summary: "Second summary" }),
    ], projects);
    expect(body).toContain("    pkg:npm/minimist@1.2.0\n    Fixed in: 1.2.6\n    First summary");
    expect(body).toContain("    pkg:pypi/pillow@12.2.0\n    Second summary");
    expect(body.match(/Fixed in:/g)).toHaveLength(1);
  });
  it("names the project and uses singular or plural finding counts", () => {
    const high = finding();
    const single = formatFindingsNotification([high], projects);
    expect(single.subject).toBe("[SBOM Tracker] 1 new finding in whiskey (1 high)");
    expect(single.body).toMatch(/^1 new finding in 1 project\.\n\nwhiskey \(version 1\.0\) - 1 finding\n/);

    const { subject } = formatFindingsNotification([high, high, finding({ severity: "CRITICAL" })], projects);
    expect(subject).toBe("[SBOM Tracker] 3 new findings in whiskey (1 critical, 2 high)");
  });

  it("counts multiple projects and lists every present severity in priority order", () => {
    const findings = [...SEVERITY_LEVELS].reverse().map((severity, index) =>
      finding({ severity, projectId: index % 2 ? "p2" : "p1" }),
    );
    const { subject, body } = formatFindingsNotification(findings, projects);
    expect(subject).toBe("[SBOM Tracker] 5 new findings in 2 projects (1 critical, 1 high, 1 medium, 1 low, 1 unknown)");
    expect(body).toMatch(/^5 new findings in 2 projects\./);
  });

  it("uses the subject limit for the project name while keeping its full name in the body", () => {
    const name = "long project ".repeat(20).trim();
    const { subject, body } = formatFindingsNotification([finding()], new Map([["p1", { name }]]));
    expect(subject).toHaveLength(99);
    expect(subject).toBe(`[SBOM Tracker] 1 new finding in ${name.slice(0, 55)}... (1 high)`);
    expect(body).toContain(`${name} - 1 finding`);
  });

  it("fits a large batch with all five severity counts into the subject", () => {
    const findings = SEVERITY_LEVELS.flatMap((severity) =>
      Array.from({ length: 100 }, (_, index) => finding({ severity, projectId: `p${index}` })),
    );
    const { subject } = formatFindingsNotification(findings, projects);
    expect(subject.length).toBeLessThanOrEqual(99);
    expect(subject).toBe("[SBOM Tracker] 500 new, 100 projects (100 critical,100 high,100 medium,100 low,100 unknown)");
  });

  it("uses the same printable ASCII project name in the subject and body", () => {
    const { subject, body } = formatFindingsNotification([finding()], new Map([
      ["p1", { name: "release\r\nnightly\x00build\x7fblue\u2028next\u200b ☃" }],
    ]));
    expect(subject).toBe("[SBOM Tracker] 1 new finding in release nightly build blue next (1 high)");
    expect(body).toContain("\nrelease nightly build blue next - 1 finding\n");
  });

  it("sorts projects by name then ID, and findings by severity, descending score, and vulnerability ID", () => {
    const input = [
      finding({ projectId: "p1", vulnId: "last-project" }),
      finding({ projectId: "p3", vulnId: "second-project" }),
      finding({ projectId: "p2", vulnId: "no-score" }),
      finding({ projectId: "p2", vulnId: "higher-score-lower-severity", severity: "MEDIUM", cvssScore: 10 }),
      finding({ projectId: "p2", vulnId: "low-score", cvssScore: 0 }),
      finding({ projectId: "p2", vulnId: "tie-b", cvssScore: 7 }),
      finding({ projectId: "p2", vulnId: "critical-no-score", severity: "CRITICAL" }),
      finding({ projectId: "p2", vulnId: "tie-a", cvssScore: 7 }),
      finding({ projectId: "p2", vulnId: "top-score", cvssScore: 9.9 }),
    ];
    const { body } = formatFindingsNotification(input, new Map([
      ["p1", { name: "zulu" }],
      ["p3", { name: "alpha", version: "3" }],
      ["p2", { name: "alpha", version: "2" }],
    ]));
    expect(body.split("\n").filter((line) => line.includes(" - "))).toEqual([
      "alpha (version 2) - 7 findings", "alpha (version 3) - 1 finding", "zulu - 1 finding",
    ]);
    expect(body.match(/^  (?:CRITICAL|HIGH|MEDIUM).*$/gm)).toEqual([
      "  CRITICAL      critical-no-score",
      "  HIGH     9.9  top-score",
      "  HIGH     7.0  tie-a",
      "  HIGH     7.0  tie-b",
      "  HIGH     0.0  low-score",
      "  HIGH          no-score",
      "  MEDIUM   10.0 higher-score-lower-severity",
      "  HIGH          second-project",
      "  HIGH          last-project",
    ]);
    expect(input[0]?.vulnId).toBe("last-project");
  });

  it("renders the CVEs, reopened marker, one-line fields, short summary, and encoded UI links", () => {
    const projectId = "p/1 ?#";
    const vulnId = "GHSA /?#é\n1";
    const summaryStart = "First line second ";
    const summary = `  First\r\nline\t second ${"x".repeat(120)}  `;
    const { body } = formatFindingsNotification([
      finding({
        projectId, vulnId, purl: "pkg:npm/tool@1\nbuild", severity: "CRITICAL", cvssScore: 9.8,
        aliases: ["PYSEC-1", "CVE-2026-1", "CVE-2026-2\rtext", "OSV-1"], summary,
        firstSeenAt: "2026-11-18T00:00:00.000Z",
      }),
    ], new Map([[projectId, { name: "whiskey", version: "1.0\nrelease" }]]), webUrl);
    expect(body).toBe([
      "1 new finding in 1 project.", "",
      "whiskey (version 1.0 release) - 1 finding",
      `${webUrl}/projects/p%2F1%20%3F%23`, "",
      "  CRITICAL 9.8  GHSA /?#é 1 (CVE-2026-1, CVE-2026-2 text)  [reopened]",
      "    pkg:npm/tool@1 build",
      `    ${summaryStart}${"x".repeat(99)}...`,
      `    ${webUrl}/vulns/GHSA%20%2F%3F%23%C3%A9%0A1`, "",
      "Record analysis or suppress findings in the Audit view:", `${webUrl}/audit`,
    ].join("\n"));
  });

  it("falls back to the ID and omits link lines when the web URL is unset", () => {
    const { subject, body } = formatFindingsNotification([finding({ aliases: ["GHSA-1"], summary: " \n" })], new Map());
    expect(subject).toBe("[SBOM Tracker] 1 new finding in p1 (1 high)");
    expect(body).toBe([
      "1 new finding in 1 project.", "", "p1 - 1 finding", "",
      "  HIGH          OSV-1", "    pkg:npm/library@1", "",
      "Record analysis or suppress findings in the Audit view:",
    ].join("\n"));
  });

  it("shares the display cap across projects while keeping project totals and links", () => {
    const findings = [
      ...Array.from({ length: 49 }, (_, index) => finding({ vulnId: `OSV-${String(index).padStart(2, "0")}` })),
      ...["OSV-52", "OSV-51", "OSV-50"].map((vulnId) => finding({ projectId: "p2", vulnId })),
      finding({ projectId: "p3", vulnId: "OSV-53" }),
    ];
    const { subject, body } = formatFindingsNotification(findings, new Map(), webUrl);
    expect(subject).toBe("[SBOM Tracker] 53 new findings in 3 projects (53 high)");
    expect(body.match(/\/vulns\//g)).toHaveLength(50);
    expect(body).toContain(`p1 - 49 findings (showing 46)\n${webUrl}/projects/p1`);
    expect(body).toContain(`${webUrl}/vulns/OSV-45`);
    expect(body).not.toMatch(/OSV-4[678]/);
    expect(body).toContain(`p2 - 3 findings\n${webUrl}/projects/p2`);
    for (const id of ["OSV-50", "OSV-51", "OSV-52", "OSV-53"]) expect(body).toContain(`${webUrl}/vulns/${id}`);
    expect(body).toContain(`p3 - 1 finding\n${webUrl}/projects/p3\n`);
    expect(body).toContain("\n\n...and 3 more findings. See the project pages above.\n\n");
  });
});
