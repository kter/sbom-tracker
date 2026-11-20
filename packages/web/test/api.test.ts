import { describe, expect, it, vi } from "vitest";
import { ApiError, createApiClient, UnauthorizedError } from "../src/api";

const base = "https://api.example.test/stage";
const token = "example-access-token";

function setup(getAccessToken: () => string | undefined = () => token) {
  const fetcher = vi.fn<typeof fetch>();
  const unauthorized = vi.fn<(message: string) => void>();
  const api = createApiClient(`${base}/`, getAccessToken, unauthorized, fetcher);
  return { api, fetcher, unauthorized };
}

describe("UI API requests", () => {
  it("lists projects with a cursor, limit, abort signal, and bearer access token", async () => {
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
    await api.listComponents(projectId, { nextToken: "token=" });
    await api.listFindings(projectId, "suppressed", { limit: 50, nextToken: "a&b" });
    await api.listFindings(projectId, "all");
    await api.getVulnerability("CVE/日本");

    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method])).toEqual([
      [project, "GET"],
      [`${project}/components?nextToken=token%3D`, "GET"],
      [`${project}/findings?limit=50&nextToken=a%26b&state=suppressed`, "GET"],
      [`${project}/findings?state=all`, "GET"],
      [`${base}/ui/vulns/CVE%2F%E6%97%A5%E6%9C%AC`, "GET"],
    ]);
  });

  it("sends the JSON payload for project creation and finding state changes", async () => {
    const { api, fetcher } = setup();
    const created = { id: "project1", name: "example", version: "", componentCount: 0, openFindingCount: 0 };
    const updated = { findingId: "finding/?", state: "open" };
    fetcher.mockResolvedValueOnce(Response.json(created, { status: 201 }));
    fetcher.mockResolvedValueOnce(Response.json(updated));

    await expect(api.createProject({ name: "example" })).resolves.toEqual(created);
    await expect(api.setFindingState("p/1", "finding/?", "open")).resolves.toEqual(updated);

    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method, init?.body])).toEqual([
      [`${base}/ui/projects`, "POST", '{"name":"example"}'],
      [`${base}/ui/projects/p%2F1/findings/finding%2F%3F`, "PATCH", '{"state":"open"}'],
    ]);
    for (const [, init] of fetcher.mock.calls) {
      const headers = new Headers(init?.headers);
      expect(headers.get("content-type")).toBe("application/json");
      expect(headers.get("authorization")).toBe(`Bearer ${token}`);
    }
  });

  it("lists, creates, and deletes API keys, accepting delete's empty 204 response", async () => {
    const { api, fetcher } = setup();
    const created = { keyId: "id/?", name: "build", key: "sample-raw-key" };
    fetcher.mockResolvedValueOnce(Response.json({ items: [] }));
    fetcher.mockResolvedValueOnce(Response.json(created, { status: 201 }));
    fetcher.mockResolvedValueOnce(new Response(null, { status: 204 }));

    await expect(api.listApiKeys({ limit: 5 })).resolves.toEqual({ items: [] });
    await expect(api.createApiKey("build")).resolves.toEqual(created);
    await expect(api.deleteApiKey(created.keyId)).resolves.toBeUndefined();
    expect(fetcher.mock.calls.map(([url, init]) => [url, init?.method, init?.body])).toEqual([
      [`${base}/ui/api-keys?limit=5`, "GET", undefined],
      [`${base}/ui/api-keys`, "POST", '{"name":"build"}'],
      [`${base}/ui/api-keys/id%2F%3F`, "DELETE", undefined],
    ]);
    expect(new Headers(fetcher.mock.calls[2]?.[1]?.headers).get("content-type")).toBeNull();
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
