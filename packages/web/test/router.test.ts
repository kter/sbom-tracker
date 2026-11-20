import { describe, expect, it } from "vitest";
import { matchPath, projectHref, vulnerabilityHref } from "../src/router";

describe("matchPath", () => {
  it("matches the root and exact static routes, with optional trailing slash", () => {
    expect(matchPath("/", "/")).toEqual({});
    expect(matchPath("/api-keys", "/api-keys/?tab=active#heading")).toEqual({});
    expect(matchPath("/api-keys", "/api-keys-extra")).toBeNull();
    expect(matchPath("/", "/other")).toBeNull();
  });

  it("decodes path parameters once, including reserved characters and Unicode", () => {
    const projectId = "example/依存?#%2F";
    expect(matchPath("/projects/:projectId", `${projectHref(projectId)}?filter=open`)).toEqual({ projectId });
    expect(matchPath("/vulns/:vulnId", vulnerabilityHref("GHSA:abc+def"))).toEqual({ vulnId: "GHSA:abc+def" });
    expect(matchPath("/projects/:projectId/findings/:findingId", "/projects/a/findings/b")).toEqual({ projectId: "a", findingId: "b" });
  });

  it.each(["/projects", "/projects/", "/projects//", "/projects/a/b", "/projects/%", "/projects/%FF", "/vulns/a", "projects/a"])
    ("rejects missing, extra, or malformed segments in %s", (path) => {
      expect(matchPath("/projects/:projectId", path)).toBeNull();
    });
});
