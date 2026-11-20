import { describe, expect, it } from "vitest";
import { queryChoice, readQuery, withQuery } from "../src/query";
import { componentHref, matchPath, projectHref, vulnerabilityHref } from "../src/router";

describe("matchPath", () => {
  it("matches the root and exact static routes, with optional trailing slash", () => {
    expect(matchPath("/", "/")).toEqual({});
    expect(matchPath("/audit", "/audit/?groupBy=vulnerability#heading")).toEqual({});
    expect(matchPath("/audit", "/audit-extra")).toBeNull();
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

describe("route queries", () => {
  it("round-trips a purl with reserved characters and existing percent escapes", () => {
    const purl = "pkg:maven/org.example/依存@1?foo=a+b#path%2Fpart";
    const href = componentHref(purl);
    expect(href).toBe("/components/view?purl=pkg%3Amaven%2Forg.example%2F%E4%BE%9D%E5%AD%98%401%3Ffoo%3Da%2Bb%23path%252Fpart");
    expect(matchPath("/components/view", href)).toEqual({});
    expect(readQuery(href).get("purl")).toBe(purl);
  });

  it("adds, replaces and clears keys while preserving unrelated keys and the hash", () => {
    expect(withQuery("/audit?q=old&q=older&state=resolved&offset=100#top?unused", {
      q: "new + value", groupBy: "vulnerability", offset: undefined,
    })).toBe("/audit?q=new%20%2B%20value&state=resolved&groupBy=vulnerability#top?unused");
    expect(withQuery("/audit?q=old#top", { q: undefined })).toBe("/audit#top");
    expect(withQuery("/ui/components", { q: "left pad+x" })).toBe("/ui/components?q=left%20pad%2Bx");
    expect(readQuery(withQuery("/a", { q: "a b+c" })).get("q")).toBe("a b+c");
    expect(withQuery("/audit", { offset: 0 })).toBe("/audit?offset=0");
    expect(readQuery("/audit#section?q=ignored").has("q")).toBe(false);
  });

  it("accepts only supported values for select filters", () => {
    const query = readQuery("/audit?state=resolved&severity=invalid");
    expect(queryChoice(query, "state", ["open", "resolved", "all"])).toBe("resolved");
    expect(queryChoice(query, "severity", ["HIGH", "LOW"])).toBeUndefined();
    expect(queryChoice(query, "suppressed", ["true", "false", "all"])).toBeUndefined();
  });
});
