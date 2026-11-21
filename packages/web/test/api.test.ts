import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { DEFAULT_ANALYSIS } from "../../core/src/analysis";
import { changedAnalysis } from "../src/analysis";
import { ApiError, createApiClient, UnauthorizedError } from "../src/api";

const base = "https://api.example.test/stage";
const token = "example-id-token";

function setup(getIdToken: () => string | undefined = () => token) {
  const fetcher = vi.fn<typeof fetch>();
  const unauthorized = vi.fn<(message: string) => void>();
  const api = createApiClient(`${base}/`, getIdToken, unauthorized, fetcher);
  return { api, fetcher, unauthorized };
}

describe("UI API requests", () => {
  it("exposes aliases on finding responses and canonical IDs on vulnerability details", async () => {
    const { api, fetcher } = setup();
    fetcher.mockResolvedValueOnce(Response.json({ items: [{ aliases: ["PYSEC-1"] }] }))
      .mockResolvedValueOnce(Response.json({ items: [{ aliases: ["PYSEC-1"] }], total: 1 }))
      .mockResolvedValueOnce(Response.json({ id: "PYSEC-1", canonicalId: "GHSA-1" }));

    const results = await api.listFindings("p1", { state: "open", suppressed: "false" });
    const groups = await api.listPortfolioFindings({ groupBy: "vulnerability", limit: 10, offset: 0 });
    const vulnerability = await api.getVulnerability("PYSEC-1");
    expectTypeOf<(typeof results.items)[number]["aliases"]>().toEqualTypeOf<string[]>();
    expectTypeOf<(typeof groups.items)[number]["aliases"]>().toEqualTypeOf<string[]>();
    expectTypeOf<typeof vulnerability.canonicalId>().toEqualTypeOf<string | undefined>();
    expect(results.items[0]?.aliases).toEqual(["PYSEC-1"]);
    expect(groups.items[0]?.aliases).toEqual(["PYSEC-1"]);
    expect(vulnerability.canonicalId).toBe("GHSA-1");
  });

  it("lists projects with a cursor, limit, abort signal, and bearer ID token", async () => {
    const { api, fetcher } = setup();
    const page = { items: [], nextToken: "next+=" };
    const { signal } = new AbortController();
    fetcher.mockResolvedValueOnce(Response.json(page));

    await expect(api.listProjects({ limit: 10, nextToken: "first+/=" }, signal)).resolves.toEqual(page);
    const [url, init] = fetcher.mock.calls[0]!;
    expect(url).toBe(`${base}/ui/projects?limit=10&nextToken=first%2B%2F%3D`);
    expect(init).toMatchObject({ method: "GET", signal });
    expect(init?.body).toBeUndefined();
    const headers = new Headers(init?.headers);
    expect(headers.get("authorization")).toBe(`Bearer ${token}`);
    expect(headers.get("content-type")).toBeNull();
  });

  it("encodes resource IDs in project, component, vulnerability, and finding requests", async () => {
    const { api, fetcher } = setup();
    fetcher.mockImplementation(async () => Response.json({ items: [] }));
    const projectId = "repo/a + #?";
    const project = `${base}/ui/projects/repo%2Fa%20%2B%20%23%3F`;
    await api.getProject(projectId);
    await api.listProjectComponents(projectId, { nextToken: "token=" });
    await api.listFindings(projectId, { state: "resolved", suppressed: "true" }, { limit: 50, nextToken: "a&b" });
    await api.listFindings(projectId, { state: "all", suppressed: "all" });
    await api.getVulnerability("CVE/日本");

    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method])).toEqual([
      [project, "GET"],
      [`${project}/components?nextToken=token%3D`, "GET"],
      [`${project}/findings?limit=50&nextToken=a%26b&state=resolved&suppressed=true`, "GET"],
      [`${project}/findings?state=all&suppressed=all`, "GET"],
      [`${base}/ui/vulns/CVE%2F%E6%97%A5%E6%9C%AC`, "GET"],
    ]);
  });

  it("sends the JSON payload for project creation", async () => {
    const { api, fetcher } = setup();
    const created = { id: "project1", name: "example", version: "", componentCount: 0, openFindingCount: 0 };
    fetcher.mockResolvedValueOnce(Response.json(created, { status: 201 }));

    await expect(api.createProject({ name: "example" })).resolves.toEqual(created);

    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method, init?.body])).toEqual([
      [`${base}/ui/projects`, "POST", '{"name":"example"}'],
    ]);
    for (const [, init] of fetcher.mock.calls) {
      const headers = new Headers(init?.headers);
      expect(headers.get("content-type")).toBe("application/json");
      expect(headers.get("authorization")).toBe(`Bearer ${token}`);
    }
  });

  it("PATCHes project changes and accepts a bodyless DELETE response", async () => {
    const { api, fetcher } = setup();
    const updated = { id: "project/1", name: "example", version: "", componentCount: 0, openFindingCount: 0 };
    fetcher.mockResolvedValueOnce(Response.json(updated)).mockResolvedValueOnce(new Response(null, { status: 204 }));

    await expect(api.updateProject(updated.id, { version: "" })).resolves.toEqual(updated);
    await expect(api.deleteProject(updated.id)).resolves.toBeUndefined();

    const path = `${base}/ui/projects/project%2F1`;
    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method, init?.body])).toEqual([
      [path, "PATCH", '{"version":""}'], [path, "DELETE", undefined],
    ]);
    expect(new Headers(fetcher.mock.calls[0]?.[1]?.headers).get("content-type")).toBe("application/json");
    const deleteHeaders = new Headers(fetcher.mock.calls[1]?.[1]?.headers);
    expect(deleteHeaders.get("content-type")).toBeNull();
    expect(deleteHeaders.get("authorization")).toBe(`Bearer ${token}`);
  });

  it("requests portfolio component lists, component details and vulnerability lists", async () => {
    const { api, fetcher } = setup();
    const purl = "pkg:npm/%40example/a@1.0.0?x=a+b#dist";
    const page = { items: [], nextToken: "next=" };
    const component = { purl, type: "npm", name: "a", projects: [], vulnerabilities: [{ id: "OSV-1", severity: "HIGH", fixedVersion: "2" }] };
    fetcher.mockResolvedValueOnce(Response.json(page)).mockResolvedValueOnce(Response.json(component)).mockResolvedValueOnce(Response.json(page));

    await expect(api.listComponents({ q: "foo + bar", limit: 12, nextToken: "cursor/=" })).resolves.toEqual(page);
    const detail = await api.getComponent(purl);
    expectTypeOf<(typeof detail.vulnerabilities)[number]["fixedVersion"]>().toEqualTypeOf<string | undefined>();
    expect(detail).toEqual(component);
    await expect(api.listVulnerabilities({ severity: "HIGH", q: "CVE:1", nextToken: "next+" })).resolves.toEqual(page);

    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method, init?.body])).toEqual([
      [`${base}/ui/components?q=foo%20%2B%20bar&limit=12&nextToken=cursor%2F%3D`, "GET", undefined],
      [`${base}/ui/component?purl=pkg%3Anpm%2F%2540example%2Fa%401.0.0%3Fx%3Da%2Bb%23dist`, "GET", undefined],
      [`${base}/ui/vulnerabilities?severity=HIGH&q=CVE%3A1&nextToken=next%2B`, "GET", undefined],
    ]);
  });

  it("requests audit findings and grouped findings with offset paging and filters", async () => {
    const { api, fetcher } = setup();
    const page = { items: [], total: 101 };
    fetcher.mockImplementation(async () => Response.json(page));
    const { signal } = new AbortController();

    await expect(api.listPortfolioFindings({ limit: 50, offset: 0 }, signal)).resolves.toEqual(page);
    await expect(api.listPortfolioFindings({
      state: "open", suppressed: "all", severity: "CRITICAL", analysisState: "IN_TRIAGE", q: "project/a", offset: 50, limit: 50, groupBy: "vulnerability",
    }, signal)).resolves.toEqual(page);

    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method, init?.body, init?.signal])).toEqual([
      [`${base}/ui/findings?limit=50&offset=0`, "GET", undefined, signal],
      [`${base}/ui/findings?state=open&suppressed=all&severity=CRITICAL&analysisState=IN_TRIAGE&q=project%2Fa&offset=50&limit=50&groupBy=vulnerability`, "GET", undefined, signal],
    ]);
  });

  it("loads analysis and sends a patch of changed fields and comment in the PUT body", async () => {
    const { api, fetcher } = setup();
    const { signal } = new AbortController();
    const draft = { ...DEFAULT_ANALYSIS, state: "FALSE_POSITIVE" as const, suppressed: true };
    const initial = { finding: { findingId: "finding/?", analysis: DEFAULT_ANALYSIS }, trail: [] };
    const saved = { finding: { findingId: "finding/?", analysis: draft }, trail: [{ commenter: "user@example.test", comment: "Reviewed" }] };
    fetcher.mockResolvedValueOnce(Response.json(initial)).mockResolvedValueOnce(Response.json(saved));

    await expect(api.getAnalysis("p/1", "finding/?", signal)).resolves.toEqual(initial);
    await expect(api.putAnalysis("p/1", "finding/?", changedAnalysis(DEFAULT_ANALYSIS, draft, "Reviewed"))).resolves.toEqual(saved);

    const path = `${base}/ui/projects/p%2F1/findings/finding%2F%3F/analysis`;
    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method, init?.body])).toEqual([
      [path, "GET", undefined],
      [path, "PUT", '{"analysisState":"FALSE_POSITIVE","suppressed":true,"comment":"Reviewed"}'],
    ]);
    expect(fetcher.mock.calls[0]?.[1]?.signal).toBe(signal);
    expect(new Headers(fetcher.mock.calls[1]?.[1]?.headers).get("content-type")).toBe("application/json");
  });
});

describe("UI API errors", () => {
  it.each([[400, "Invalid nextToken"], [404, "Project not found"], [409, "A project with this name and version already exists"], [500, "Internal server error"]])
    ("maps HTTP %i to an ApiError and preserves the backend message", async (status, message) => {
      const { api, fetcher, unauthorized } = setup();
      fetcher.mockResolvedValueOnce(Response.json({ message }, { status }));
      const request = api.listProjects();
      await expect(request).rejects.toBeInstanceOf(ApiError);
      await expect(request).rejects.toMatchObject({ status, message });
      expect(unauthorized).not.toHaveBeenCalled();
    });

  it("gives a status-based message when the response body has no usable message", async () => {
    const { api, fetcher } = setup();
    fetcher.mockResolvedValueOnce(new Response("Service unavailable", { status: 503 }));
    await expect(api.listProjects()).rejects.toMatchObject({ status: 503, message: "Request failed (HTTP 503)." });
  });

  it("signals 401 distinctly and notifies the session handler", async () => {
    const { api, fetcher, unauthorized } = setup();
    fetcher.mockResolvedValueOnce(Response.json({ message: "Unauthorized" }, { status: 401 }));
    const request = api.listProjects();
    await expect(request).rejects.toBeInstanceOf(UnauthorizedError);
    await expect(request).rejects.toMatchObject({ status: 401, message: "Unauthorized" });
    expect(unauthorized).toHaveBeenCalledExactlyOnceWith("Unauthorized");
  });

  it("rejects missing credentials without sending a request", async () => {
    const { api, fetcher, unauthorized } = setup(() => undefined);
    await expect(api.listProjects()).rejects.toBeInstanceOf(UnauthorizedError);
    expect(fetcher).not.toHaveBeenCalled();
    expect(unauthorized).toHaveBeenCalledOnce();
  });
});
