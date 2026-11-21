import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { e2ePassword, uploadSbom } from "./aws.js";

const username = process.env.E2E_USERNAME ?? "e2e@sbom-tracker.invalid";
// minimist 1.2.0 has a CRITICAL GHSA advisory (prototype pollution) that OSV has reported for years.
const criticalPurl = "pkg:npm/minimist@1.2.0";
const criticalVuln = "GHSA-xvch-5gv4-984h";
const v4Vuln = "GHSA-g3hv-75wg-m249";
// pillow 12.2.0: OSV returns both GHSA-v9pv-5gc8-w2m6 and its twin PYSEC-2026-4339 (shared CVE-2026-96639).
const pillowPurl = "pkg:pypi/pillow@12.2.0";
const groupedVuln = "GHSA-v9pv-5gc8-w2m6";
const aliasVuln = "PYSEC-2026-4339";

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByRole("button", { name: "Sign in with Cognito" }).click();
  // Cognito's hosted UI renders the form twice (narrow and wide layouts); use the visible one.
  await page.locator('input[name="username"]:visible').fill(username);
  await page.locator('input[name="password"]:visible').fill(e2ePassword());
  await page.locator('input[type="submit"]:visible, button[type="submit"]:visible').first().click();
  await expect(page.getByRole("heading", { level: 1, name: "Projects" })).toBeVisible();
}

test("project lifecycle: upload, analyze, audit, portfolio views, rename and delete", async ({ page }) => {
  const name = `e2e-${Date.now()}`;
  let projectId = "";

  await test.step("sign in through Cognito", () => signIn(page));

  await test.step("create a project", async () => {
    await page.getByLabel("Name").fill(name);
    await page.getByLabel(/^Version/).fill("1");
    await page.getByRole("button", { name: "Create project" }).click();
    await page.getByRole("link", { name, exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
    projectId = new URL(page.url()).pathname.split("/").pop()!;
    expect(projectId).toMatch(/^[0-9a-f-]{36}$/);
  });

  await test.step("upload an SBOM the way CI does and wait for findings", async () => {
    const config = await (await page.request.get("/config.json")).json() as { sbomBucket: string };
    uploadSbom(config.sbomBucket, projectId, join(import.meta.dirname, "fixtures/bom.json"));
    const analyze = page.getByRole("button", { name: `Analyze ${criticalPurl} for ${criticalVuln}` });
    await expect.poll(async () => {
      await page.reload();
      // Count only after the project and its findings have loaded.
      await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
      await page.waitForLoadState("networkidle");
      return analyze.count();
    }, { timeout: 120_000, intervals: [3_000] }).toBe(1);
    await expect(page.getByRole("region", { name: "Findings" })).toContainText("Critical", { ignoreCase: true });
    // OSV's ranges for this advisory are [1.0.0, 1.2.6) and [0, 0.2.4); 1.2.0 needs 1.2.6.
    await expect(page.getByRole("row").filter({ has: analyze })).toContainText("1.2.6");
  });

  await test.step("record an analysis and check the audit trail", async () => {
    await page.getByRole("button", { name: `Analyze ${criticalPurl} for ${criticalVuln}` }).click();
    const panel = page.getByRole("dialog", { name: "Finding analysis" });
    await expect(panel.getByText("No audit entries.")).toBeVisible();

    await panel.getByLabel("Analysis state").selectOption({ label: "Exploitable" });
    await panel.getByLabel("Comment").fill("Reachable from the CLI parser (e2e)");
    await panel.getByRole("button", { name: "Save" }).click();
    const trail = panel.locator(".analysis-trail");
    await expect(trail).toContainText("Analysis: NOT_SET → EXPLOITABLE");
    await expect(trail).toContainText("Reachable from the CLI parser (e2e)");
    await expect(trail).toContainText(username);

    await panel.getByLabel("Suppressed").check();
    await panel.getByRole("button", { name: "Save" }).click();
    await expect(trail).toContainText("Suppressed");
    await panel.getByRole("button", { name: "Close" }).click();
    await expect(panel).toBeHidden();
  });

  await test.step("suppressed findings are hidden by default and shown on request", async () => {
    const analyze = page.getByRole("button", { name: `Analyze ${criticalPurl} for ${criticalVuln}` });
    await expect(analyze).toHaveCount(0);
    await page.getByLabel("Suppressed").selectOption({ label: "Show" });
    await expect(analyze).toHaveCount(1);
    const row = page.getByRole("row").filter({ has: analyze });
    await expect(row).toContainText("Exploitable");
    await expect(row).toContainText("Suppressed");
  });

  await test.step("audit page lists the project's findings and groups them", async () => {
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Audit" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Vulnerability Audit" })).toBeVisible();
    await page.getByLabel("Search findings").fill(name);
    const findings = page.getByRole("region", { name: "Findings" });
    await expect(findings).toContainText("pkg:npm/lodash@4.17.15");
    await expect(findings).toContainText(name);
    // The suppressed minimist finding stays out of the default view.
    await expect(findings).not.toContainText(criticalVuln);

    await page.getByRole("button", { name: "Grouped by vulnerability" }).click();
    await expect(page.getByRole("region", { name: "Findings grouped by vulnerability" }).getByRole("row")).not.toHaveCount(0);
  });

  await test.step("OSV aliases are grouped into one finding", async () => {
    await page.goto(`/audit?q=${groupedVuln}`);
    const row = page.getByRole("region", { name: "Findings" }).getByRole("row").filter({ hasText: name });
    await expect(row).toHaveCount(1);
    await expect(row).toContainText(pillowPurl);
    await expect(row).toContainText(aliasVuln);
    // The PYSEC twin is not a finding of its own; its page points to the grouped record.
    await page.goto(`/vulns/${aliasVuln}`);
    await expect(page.getByText("Alias of")).toBeVisible();
    await expect(page.getByRole("link", { name: groupedVuln, exact: true })).toBeVisible();
  });

  await test.step("components page finds the package and shows where it is used", async () => {
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Components" }).click();
    await page.getByLabel("Search components").fill("minimist");
    await page.getByRole("region", { name: "Components" }).getByRole("link", { name: criticalPurl }).click();
    await expect(page.getByRole("heading", { level: 2, name: "Projects using this component" })).toBeVisible();
    await expect(page.getByRole("link", { name: new RegExp(name) })).toBeVisible();
    await expect(page.getByRole("link", { name: criticalVuln })).toBeVisible();
  });

  await test.step("vulnerabilities page finds the advisory", async () => {
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Vulnerabilities" }).click();
    await page.getByLabel("Search vulnerabilities").fill(criticalVuln);
    await expect(page.getByRole("region", { name: "Vulnerabilities" }).getByRole("link", { name: criticalVuln })).toBeVisible();
  });

  await test.step("vulnerability page shows the CVSS v4.0 base score", async () => {
    // GHSA-g3hv-75wg-m249 (minimatch) only has a CVSS v4.0 vector: AV:N/AC:L/AT:N/PR:N/UI:N/VA:L → 6.9.
    await page.goto(`/vulns/${v4Vuln}`);
    await expect(page.getByText(/CVSS v4\.0\s*6\.9/)).toBeVisible();
    await expect(page.getByText("CVSS v3.x")).toHaveCount(0);
  });

  await test.step("rename the project", async () => {
    await page.goto(`/projects/${projectId}`);
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await page.getByLabel("Name").fill(`${name}-renamed`);
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: `${name}-renamed` })).toBeVisible();
  });

  await test.step("delete the project after typing its name", async () => {
    await page.getByRole("button", { name: "Delete project" }).click();
    const confirm = page.getByRole("button", { name: "Delete", exact: true });
    await expect(confirm).toBeDisabled();
    await page.getByLabel(/to confirm/).fill(`${name}-renamed`);
    await confirm.click();
    await expect(page.getByRole("heading", { level: 1, name: "Projects" })).toBeVisible();
    await expect(page.getByRole("link", { name: `${name}-renamed`, exact: true })).toHaveCount(0);
    expect(new URL(page.url()).pathname).toBe("/");
  });
});
